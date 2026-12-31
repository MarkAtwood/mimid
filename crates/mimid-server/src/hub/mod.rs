//! The hub role: rooms this provider hosts, commit validation, room policy
//! enforcement and fanout (plan of mimid-1wgh.6).
//!
//! A [`Hub`] holds one [`Observer`] per hosted room, keyed by room URI. At
//! startup each Observer is rebuilt from the room's stored GroupInfo and
//! ratchet tree, in a fresh in-memory [`mimi_mls::Store`], and the room's
//! stored pending proposals are replayed into it (decision mimid-1wgh.6.6).
//! The same rebuild undoes in-memory changes that a refused or failed
//! request made after the Observer accepted them.
//!
//! # Limitations
//!
//! - [`Hub::group_info`] has the limitations listed in `group_info.rs`:
//!   a BasicCredential's identity rests on the authenticated provider
//!   (with the exceptions listed there), and join codes are not
//!   supported.
//! - [`Hub::key_material`] proxies requests for users of other providers
//!   only if [`Hub::with_peers`] gave the hub a peer client, and serves
//!   users of this provider only if [`Hub::with_local_key_material`] gave
//!   it a [`LocalKeyMaterial`]; its limitations are listed in
//!   `key_material.rs`.
//! - [`Hub::report_abuse`] checks `canReportAbuse`, validates franks and
//!   logs; no action follows (decision mimid-1wgh.21). Its limitations are listed in `abuse.rs`.
//! - [`Hub::submit_message`] has the limitations listed in `submit.rs`: the
//!   hub cannot authenticate a PrivateMessage's sender, does not withhold
//!   messages from clients whose removal is pending (protocol-07 §5.3), and
//!   refuses messages in rooms with a malformed policy component. Rooms
//!   without franking are hosted (decision mimid-1wgh.52); rooms without
//!   a `base_room_policy` only if the operator turns
//!   [`HubRequirements::room_policy`] off (bead mimid-jf20).
//! - A room without a `base_room_policy` that the hub already stores is
//!   still served as an open room after a restart with
//!   [`HubRequirements::room_policy`] on; the hub logs a warning
//!   (`open_room_kept`) for each at start.
//! - [`Hub::update`] has the limitations listed in `update.rs`.
//! - Room size. A Welcome fanout body and a groupInfo response each carry
//!   the room's whole ratchet tree, and each must fit
//!   [`crate::http::MAX_BODY_LEN`] (4 MiB), the most one provider reads
//!   from another (decisions mimid-1wgh.6.67, mimid-1wgh.81; Mark kept the
//!   cap on 2026-11-21). A Commit whose Welcome cannot reach its new
//!   members either way is refused (`welcome_too_large`). The tree grows by
//!   246 octets per leaf with BasicCredential leaves, measured with
//!   `tests/hub_welcome_tree.rs` at 65 and 257 leaves (15,976 and 63,210
//!   octets), and by about 315 with every parent node filled in, so the
//!   cap holds about 13,000 to 17,000 leaves: roughly 4,000 to 5,500
//!   members at three devices each, fewer with did:webvh leaves, which
//!   carry the user's DID log. The drafts give no way to fetch a tree in
//!   parts (WG note, bead mimid-3hoq).
//! - If a room cannot be rebuilt after a failed request, it is dropped from
//!   memory, and requests for it get [`HubError::NoSuchRoom`] until the hub
//!   restarts. Its stored state is kept (decision mimid-1wgh.6.58).
//! - Each room has a lock of its own (`registry.rs`; bead
//!   mimid-1wgh.6.85), held across its store write, so one room still
//!   takes one request at a time; rooms share the store's single writer.
//!   The rules across rooms (room-policy-04 §5) read the other rooms'
//!   facts as of their last accepted Commit, published before that
//!   Commit's store write: a write that then fails can have caused
//!   another room's Commit to be refused for facts never stored.
//! - The fanout worker is woken after each write only if
//!   [`Hub::with_fanout`] gave the hub its handle; otherwise it finds the
//!   rows on its next pass.
//! - The hub's signing key and franking key are stored unencrypted; see
//!   [`crate::store`].
//! - Rooms a user is alone in are capped per user ([`solo_room_cap`]),
//!   counted by the users the group's leaves name. A user with a second
//!   account can share rooms with it to raise the cap, one room per room
//!   shared; the cap bounds rooms per account, not per person. Idle rooms
//!   left to their creator or to no one are closed automatically
//!   (`close.rs`): their rows are deleted and only a tombstone for the
//!   room ID stays (bead mimid-hehk.335). An operator's close keeps the
//!   rows for inspection (decision mimid-1wgh.374).

mod abuse;
pub mod assets;
mod catchup;
pub(crate) use catchup::MAX_CATCH_UP_RESPONSE_LEN;
mod close;
use mimi_protocol::components;
pub mod fanout;
mod group_info;
mod key_material;
mod keys;
mod operator;
pub mod policy;
mod refusal;
mod registry;
mod room;
mod state;
mod submit;
mod update;

use crate::limits::FieldLimits;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use mimi_mls::mls_didwebvh::CodePoints;
use mimi_mls::observer::{Observer, ObserverError, ObserverStart, ProposalKind as MlsProposal};
use mimi_mls::wire::ProposalRef;

use crate::config::{BaseUrl, Domain};
use crate::peer::{PeerClient, PeerError};
use crate::store::{RoomSnapshot, Store, StoreError};
use fanout::FanoutHandle;
pub use key_material::{LocalKeyMaterial, LocalKeyMaterialError, LocalKeyMaterialFuture};
use keys::HubSigningKey;
pub use operator::Removal;
pub use state::normalized_uri;
pub(crate) use state::{
    identity_domain, normalized_for_lookup, note_non_user_uri, room_uri_domain, user_uri_domain,
};

/// RFC 9420 §17.1: `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`, the only
/// ciphersuite supported (decision mimid-1wgh.23).
const SUITE_1: u16 = 0x0001;

/// The most standalone proposals that may be pending in one epoch of a
/// room, beyond one for each leaf in its tree and one for each user on
/// its `participant_list`: the room-wide proposals (a GroupContextExtensions
/// or a room policy update). A proposal request that would take the epoch
/// past [`pending_proposal_cap`] is refused whole, and nothing in it is
/// stored.
///
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.376): protocol-07 §2 has
/// the hub require the next Commit to include every cached proposal
/// (decision mimid-1wgh.6.5) and sets no bound, so without one a member
/// could grow the set that Commit must carry without limit. 16 leaves room
/// for the few room-wide changes an epoch sees; the rest of the cap grows
/// with the room.
pub const PENDING_PROPOSAL_SLACK: usize = 16;

/// The most standalone proposals that may be pending in one epoch of a
/// room with `leaves` members in its tree and `listed` users on its
/// `participant_list`: `leaves + listed` plus [`PENDING_PROPOSAL_SLACK`]
/// (decision mimid-1wgh.376). Each leaf can be removed once in an epoch
/// and each listed user's entry changed once, so nothing legitimate goes
/// past it. Computed from the room as it stands at the epoch's start, on
/// each request, so it follows the room as it grows or shrinks.
#[must_use]
pub fn pending_proposal_cap(leaves: usize, listed: usize) -> usize {
    leaves
        .saturating_add(listed)
        .saturating_add(PENDING_PROPOSAL_SLACK)
}

/// The rooms a user may be the only member of beyond one for each hosted
/// room they share with another user ([`solo_room_cap`]; bead
/// mimid-hehk.302). A `CreateRoom` past it is refused
/// ([`HubError::OverQuota`]).
///
/// INVENTED, NOT FROM SPEC: protocol-07 sets no bound on the rooms one
/// user may have a hub host, and each hosted room holds memory and disk
/// until it is closed. 16 covers the user's self room
/// (docs/design/self-room.md) and the rooms a user makes and has not yet
/// had anyone join; a room someone joins stops counting and raises the
/// cap by one, so the cap follows the account's use.
pub const SOLO_ROOM_SLACK: usize = 16;

/// The most hosted rooms a user may be the only member of while sharing
/// `shared` hosted rooms with other users: `shared` plus
/// [`SOLO_ROOM_SLACK`] (bead mimid-hehk.302). Computed on each
/// `CreateRoom` from the rooms as they stand.
#[must_use]
pub fn solo_room_cap(shared: usize) -> usize {
    shared.saturating_add(SOLO_ROOM_SLACK)
}

/// A source of the current time, injectable for tests.
pub trait Clock: Send + Sync {
    /// Milliseconds since the UNIX epoch.
    fn now_ms(&self) -> u64;
}

/// The system clock. Times before the UNIX epoch read as 0, and times past
/// `u64::MAX` milliseconds as `u64::MAX`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            })
    }
}

/// A hosted room's live MLS state.
struct Room {
    /// Holds the Observer's group state; used by no other Observer.
    mls_store: mimi_mls::Store,
    observer: Observer,
    /// The ProposalRefs of the current epoch's pending proposals, in hub
    /// order: every one must be included in the next Commit (decision
    /// mimid-1wgh.6.5).
    pending: Vec<ProposalRef>,
    /// The AppDataUpdate operations among `pending` (bead mimid-1wgh.6.73).
    app_data: PendingAppData,
    /// `pending` as room policy sees each proposal, in the same order, for
    /// [`policy::authorize_pending`] (bead mimid-hehk.46).
    policy_pending: Vec<policy::Proposal>,
    /// The latest `accepted_at` stamped in this room, 0 before its first
    /// event: the floor of the next one ([`Room::stamp`]). Loaded from
    /// [`Store::last_accepted_at`] whenever the room is rebuilt.
    last_accepted_at: u64,
}

impl Room {
    /// The `accepted_at` of an event accepted in this room now, when the
    /// clock reads `now_ms`, which becomes the room's floor. Every path
    /// that accepts an event (submitMessage, a Commit, a proposal bundle)
    /// takes its timestamp here and nowhere else.
    ///
    /// Always after the room's last one, so no two events of a room share
    /// a stamp and `accepted_at` alone gives hub order, even when the
    /// clock steps back or reads the same millisecond twice (bug
    /// mimid-7n7n.35; mimi-content-10 §3.4; decision mimid-1wgh.244).
    fn stamp(&mut self, now_ms: u64) -> u64 {
        let accepted_at = next_accepted_at(self.last_accepted_at, now_ms);
        self.last_accepted_at = accepted_at;
        accepted_at
    }
}

/// The `accepted_at` of a room's next event after one stamped at `last`,
/// when the clock reads `now_ms`: the later of the clock and `last + 1`
/// (decision mimid-1wgh.244, reading B; bead mimid-7n7n.37).
///
/// Strictly later than `last`, always, so a room's stamps are unique and
/// increase in hub order. A clock that reads the same millisecond twice,
/// or one that has stepped back, leaves the room's events one millisecond
/// apart until it passes the last stamp again. The cost: a room taking
/// more than one event per millisecond runs ahead of the wall clock until
/// it slows. Receivers keep their MessageId tie-break for stamps from
/// different hubs (docs/design/self-room.md §5.1).
fn next_accepted_at(last: u64, now_ms: u64) -> u64 {
    now_ms.max(last.saturating_add(1))
}

/// The AppDataUpdate operations among an epoch's pending proposals, per
/// component: whether one removes it and whether one updates it
/// (mls-extensions-11 §4.7; bead mimid-1wgh.6.73).
#[derive(Debug, Clone, Default)]
struct PendingAppData(BTreeMap<u16, AppDataOps>);

#[derive(Debug, Clone, Copy, Default)]
struct AppDataOps {
    remove: bool,
    update: bool,
}

impl PendingAppData {
    /// Whether adding an AppDataUpdate of `component_id` (a remove when
    /// `remove`) would make the list invalid under mls-extensions-11 §4.7:
    /// two removes, or a remove and an update, for one component; or two
    /// updates of `room_metadata`, of which a Commit may carry only one
    /// (protocol-07 §7.6; decision mimid-1wgh.64).
    fn conflicts(&self, component_id: u16, remove: bool) -> bool {
        let ops = self.0.get(&component_id).copied().unwrap_or_default();
        if remove {
            ops.remove || ops.update
        } else {
            ops.remove || (ops.update && component_id == mimi_protocol::component_id::ROOM_METADATA)
        }
    }

    /// Records an AppDataUpdate of `component_id`, a remove when `remove`.
    fn record(&mut self, component_id: u16, remove: bool) {
        let ops = self.0.entry(component_id).or_default();
        if remove {
            ops.remove = true;
        } else {
            ops.update = true;
        }
    }
}

/// The public state of a hosted room, as the hub tracks it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PublicState {
    /// The current epoch.
    pub epoch: u64,
    /// The TLS-encoded GroupContext (RFC 9420 §8.1).
    pub group_context: Vec<u8>,
    /// The TLS-encoded ratchet tree (RFC 9420 §12.4.3.3).
    pub ratchet_tree: Vec<u8>,
}

/// What the operator sees of one hosted room (bead mimid-1wgh.47.2): read
/// from the hub's view of the group, nothing decrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomSummary {
    /// The room ID.
    pub room_id: String,
    /// The MLS group ID.
    pub group_id: Vec<u8>,
    /// The current epoch.
    pub epoch: u64,
    /// The members, as (leaf index, BasicCredential identity).
    pub members: Vec<(u32, Vec<u8>)>,
    /// The `participant_list` (protocol-07 §7.5), as (user, role index),
    /// or `None` if the room has none or it does not decode.
    pub participants: Option<Vec<(Vec<u8>, u32)>>,
    /// The `roles_list` (room-policy-04 §3), as (role index, role name),
    /// or `None` if the room has none or it does not decode.
    pub roles: Option<Vec<(u32, String)>>,
    /// When an operator closed the room ([`Hub::close_room`]), in
    /// milliseconds since the UNIX epoch; `None` while it is hosted
    /// (decision mimid-1wgh.374).
    pub closed_at: Option<u64>,
}

/// A hosted room's display text, from its `RoomMetaData` (protocol-07
/// §7.6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoomTexts {
    /// `room_name`. It carries no language tag.
    pub name: String,
    /// The plain-text `room_descriptions`, in order, as (language tag,
    /// text). A description whose media type is neither empty nor
    /// `text/plain`, or whose tag or text is not UTF-8, is left out.
    pub descriptions: Vec<(String, String)>,
}

impl From<&mimi_protocol::RoomMetaData> for RoomTexts {
    fn from(metadata: &mimi_protocol::RoomMetaData) -> Self {
        let descriptions = metadata
            .room_descriptions
            .iter()
            .filter_map(|description| {
                let media_type = std::str::from_utf8(&description.media_type).ok()?;
                let plain = media_type.is_empty()
                    || media_type
                        .split(';')
                        .next()
                        .is_some_and(|t| t.trim().eq_ignore_ascii_case("text/plain"));
                if !plain {
                    return None;
                }
                Some((
                    String::from_utf8(description.language_tag.clone()).ok()?,
                    String::from_utf8(description.description_content.clone()).ok()?,
                ))
            })
            .collect();
        Self {
            name: metadata.room_name.as_str().to_owned(),
            descriptions,
        }
    }
}

/// Runs `work`, a request that changes state, to its end in a task of
/// its own, and answers what it answers. An HTTP handler's future is
/// dropped when its peer's connection closes; a hub operation dropped
/// between merging a change into memory and finishing with the store
/// leaves the two apart, refusing the room's later Commits until a
/// restart (bead mimid-hehk.25). Run in its own task, the operation
/// finishes whoever is still waiting, as a live stream request already
/// does. The span goes with it.
///
/// # Errors
///
/// `work`'s own, or [`StoreError::NotCommitted`] if its task did not
/// finish (it panicked, or the runtime is shutting down).
pub(crate) async fn to_completion<T, E>(
    work: impl Future<Output = Result<T, E>> + Send + 'static,
) -> Result<T, E>
where
    T: Send + 'static,
    E: From<StoreError> + Send + 'static,
{
    use tracing::Instrument as _;
    tokio::spawn(work.in_current_span())
        .await
        .map_err(|_| StoreError::NotCommitted)?
}

/// The hub service.
pub struct Hub {
    domain: Domain,
    store: Store,
    signing_key: HubSigningKey,
    clock: Arc<dyn Clock>,
    /// Every hosted room, each behind a lock of its own (bead
    /// mimid-1wgh.6.85; see `registry.rs`).
    rooms: registry::Registry,
    /// Held for reading by each request while it holds a room, and for
    /// writing by [`Hub::admin_statement`], which rebuilds every room
    /// (see `registry.rs`).
    gate: tokio::sync::RwLock<()>,
    /// The limits on how long a write waits for its room
    /// (`crate::admission`; decision mimid-1wgh.361).
    admission: crate::admission::AdmissionLimits,
    /// The fanout worker to wake after enqueuing rows, if any.
    fanout: Option<FanoutHandle>,
    /// The client that forwards keyMaterial requests, if any.
    peers: Option<PeerClient>,
    /// Each peer's franking posture and the log of what peers do
    /// ([`crate::peer_posture`]; [`Hub::with_posture`]).
    posture: Arc<crate::peer_posture::PeerPosture>,
    /// The HTTP client for proxyDownload fetches; [`assets`]'s own when
    /// `None`.
    asset_client: Option<reqwest::Client>,
    /// This server's base URL, for recognising its own asset URLs
    /// ([`assets::local_asset_id`]); none recognises none.
    base_url: Option<BaseUrl>,
    /// The server of keyMaterial for users of this provider, if any.
    local_key_material: Option<Arc<dyn LocalKeyMaterial>>,
    /// What a new room's group must carry beyond the MLS and protocol
    /// rules (decision mimid-1wgh.52).
    requirements: HubRequirements,
    limits: FieldLimits,
    /// Peers that speak an encoding other than protocol-07 for the
    /// messages #190 extends or for `GroupInfoOption` (beads
    /// mimid-1wgh.55.5, mimid-1wgh.55.8).
    wire_profiles: BTreeMap<Domain, mimi_protocol::WireProfile>,
    /// The longest Welcome fanout body and groupInfo response the hub
    /// makes: [`crate::http::MAX_BODY_LEN`], which bounds what a peer reads
    /// (decisions mimid-1wgh.6.67, mimid-1wgh.81), unless a test lowered
    /// it with [`Hub::with_body_limit`].
    body_limit: usize,
}

/// What a deployment requires of the rooms it hosts beyond the drafts
/// (decision mimid-1wgh.52; bead mimid-1wgh.53). Franking is a SHOULD and
/// is not required by default: a room without it is hosted, and abuse
/// reports in it cannot be verified. A `base_room_policy` is required by
/// default (bead mimid-jf20): a room without one is an open room, in which
/// every participant holds every capability ([`policy::RoomState::open`]),
/// so the hub hosts one only if its operator turns
/// [`HubRequirements::room_policy`] off.
///
/// It also carries the code points under which every hosted room's
/// `did_webvh` leaves are checked against the rules of
/// draft-atwood-mls-didwebvh-credential-01 (bead mimid-1wgh.4.81.18): IANA
/// has not assigned them, so they are a setting, by default
/// [`CodePoints::DEFAULT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HubRequirements {
    /// Refuse a room whose Safe AAD does not require `frank_aad`
    /// ([`HubError::FrankAadNotRequired`]) or that has no `franking_agent`
    /// ([`HubError::MissingFrankingAgent`]): the rule of decision
    /// mimid-1wgh.6.74.
    pub franking: bool,
    /// Refuse a room without a `base_room_policy`
    /// ([`HubError::MissingBaseRoomPolicy`]): the rule of decision
    /// mimid-1wgh.6.57. On by default (bead mimid-jf20).
    pub room_policy: bool,
    /// The `did_webvh` credential type and record component the hub
    /// enforces the rules under ([`Observer::enforce_did_webvh`]).
    pub did_webvh: CodePoints,
}

impl Default for HubRequirements {
    /// No franking requirement, a `base_room_policy` required (bead
    /// mimid-jf20), and the default `did_webvh` code points.
    fn default() -> Self {
        Self::new(false, true)
    }
}

impl HubRequirements {
    /// Both requirements as given, and the default `did_webvh` code
    /// points.
    #[must_use]
    pub fn new(franking: bool, room_policy: bool) -> Self {
        Self {
            franking,
            room_policy,
            did_webvh: CodePoints::DEFAULT,
        }
    }

    /// The same, with `did_webvh` code points other than the default ones.
    #[must_use]
    pub fn with_did_webvh(mut self, code_points: CodePoints) -> Self {
        self.did_webvh = code_points;
        self
    }
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub")
            .field("domain", &self.domain)
            .field("signing_key", &self.signing_key)
            .finish_non_exhaustive()
    }
}

impl Hub {
    /// Starts the hub for `domain` on `store`: loads the hub's key pair,
    /// generating it on first start, and rebuilds every stored room.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::KeyGeneration`] or [`HubError::CorruptHubSecret`]
    /// if the key pair cannot be generated or loaded, [`HubError::Store`]
    /// if the store fails, [`HubError::MlsStore`] if an in-memory MLS store
    /// cannot be created, and [`HubError::Rebuild`] if a stored room cannot
    /// be rebuilt. A room that cannot be rebuilt stops the start rather
    /// than being skipped or deleted (decision mimid-1wgh.6.37).
    pub async fn open(
        store: Store,
        domain: Domain,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, HubError> {
        Self::open_with_requirements(store, domain, clock, HubRequirements::default()).await
    }

    /// As [`Hub::open`], with `requirements` in force from the start, so
    /// that rebuilt rooms are checked under its `did_webvh` code points.
    ///
    /// # Errors
    ///
    /// As [`Hub::open`]; a stored room whose state fails the `did_webvh`
    /// rules is a [`HubError::Rebuild`].
    pub async fn open_with_requirements(
        store: Store,
        domain: Domain,
        clock: Arc<dyn Clock>,
        requirements: HubRequirements,
    ) -> Result<Self, HubError> {
        let signing_key = HubSigningKey::load(&store).await?;
        let rooms = rebuild_rooms(&store, requirements).await?;
        let posture = Arc::new(
            crate::peer_posture::PeerPosture::open_default(
                store.clone(),
                domain.clone(),
                Arc::clone(&clock),
            )
            .await?,
        );
        tracing::info!(
            name: "hub_rooms_rebuilt",
            rooms = rooms.len(),
            "hub rooms rebuilt"
        );
        Ok(Self {
            domain,
            store,
            signing_key,
            clock,
            rooms: registry::Registry::with(rooms),
            gate: tokio::sync::RwLock::new(()),
            admission: crate::admission::AdmissionLimits::default(),
            fanout: None,
            peers: None,
            posture,
            asset_client: None,
            base_url: None,
            local_key_material: None,
            requirements,
            limits: FieldLimits::default(),
            wire_profiles: BTreeMap::new(),
            body_limit: crate::http::MAX_BODY_LEN,
        })
    }

    /// Test hook: lowers the longest Welcome fanout body and groupInfo
    /// response the hub makes from [`crate::http::MAX_BODY_LEN`] to
    /// `limit`, so that a test reaches the out-of-band ratchet tree path of
    /// decision mimid-1wgh.81 with a small room instead of one whose tree
    /// is megabytes. A deployment never calls it: a peer reads at most
    /// [`crate::http::MAX_BODY_LEN`], whatever this says.
    #[must_use]
    pub fn with_body_limit(mut self, limit: usize) -> Self {
        self.body_limit = limit.min(crate::http::MAX_BODY_LEN);
        self
    }

    /// Sets how long a write may wait for its room before the room
    /// refuses writes ([`HubError::Busy`]; `crate::admission`, decision
    /// mimid-1wgh.361). Without this,
    /// [`crate::admission::AdmissionLimits::default`] applies.
    #[must_use]
    pub fn with_admission(mut self, limits: crate::admission::AdmissionLimits) -> Self {
        self.admission = limits;
        self
    }

    /// Sets the size limits on fields the hub receives (bead
    /// mimid-1wgh.52.2). Without this, the defaults of
    /// [`FieldLimits::default`] apply.
    #[must_use]
    pub fn with_limits(mut self, limits: FieldLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets what new rooms must carry beyond the drafts (decision
    /// mimid-1wgh.52). Without this, [`HubRequirements::default`] applies:
    /// a room policy is required and franking is not. Rooms already rebuilt by [`Hub::open`] stay checked under
    /// the `did_webvh` code points they were rebuilt with; to change those,
    /// use [`Hub::open_with_requirements`].
    #[must_use]
    pub fn with_requirements(mut self, requirements: HubRequirements) -> Self {
        self.requirements = requirements;
        self
    }

    /// Gives the hub the running fanout worker, which it wakes after every
    /// write that enqueues fanout.
    #[must_use]
    pub fn with_fanout(mut self, fanout: FanoutHandle) -> Self {
        self.fanout = Some(fanout);
        self
    }

    /// The running fanout worker's handle, if [`Hub::with_fanout`] gave
    /// it one.
    ///
    /// For a caller following delivery through
    /// [`FanoutHandle::passed`](fanout::FanoutHandle::passed) rather
    /// than asking the outbox over and over.
    #[must_use]
    pub fn fanout(&self) -> Option<&FanoutHandle> {
        self.fanout.as_ref()
    }

    /// Gives the hub the client it forwards keyMaterial requests through
    /// (decision mimid-1wgh.6.20).
    #[must_use]
    pub fn with_peers(mut self, peers: PeerClient) -> Self {
        self.peers = Some(peers);
        self
    }

    /// Sets each peer's franking posture and where what peers do is
    /// recorded (docs/design/peer-posture.md; decision mimid-1wgh.371):
    /// an unfranked submitMessage in a franked room is accepted or
    /// refused by the sending peer's mode and pin
    /// ([`crate::peer_posture::PeerPosture::unfranked`]). Without this,
    /// every peer is `learn`, over the hub's store. INVENTED, NOT FROM
    /// SPEC.
    #[must_use]
    pub fn with_posture(mut self, posture: Arc<crate::peer_posture::PeerPosture>) -> Self {
        self.posture = posture;
        self
    }

    /// The posture [`Hub::with_posture`] set, for the routes that read and
    /// clear it and the code that observes peers.
    #[must_use]
    pub fn posture(&self) -> &Arc<crate::peer_posture::PeerPosture> {
        &self.posture
    }

    /// Fetches proxyDownload assets with `client` instead of [`assets`]'s
    /// own (no redirects, https only, [`assets::ASSET_TIMEOUT`]); it
    /// should keep those limits. For other TLS roots, or tests.
    #[must_use]
    pub fn with_asset_client(mut self, client: reqwest::Client) -> Self {
        self.asset_client = Some(client);
        self
    }

    /// protocol-07 §5.10.2 proxyDownload: fetches `download_url` for the
    /// peer `from` ([`assets`]).
    ///
    /// # Errors
    ///
    /// [`HubError::NotConfigured`] without a peer map,
    /// [`HubError::AssetRefused`] if the request or URL is refused,
    /// [`HubError::AssetFetch`], [`HubError::AssetStatus`] or
    /// [`HubError::AssetTooLarge`] if the fetch fails.
    pub async fn proxy_download(
        &self,
        from: &Domain,
        download_url: &str,
    ) -> Result<assets::Asset, HubError> {
        let peers = self
            .peers
            .as_ref()
            .ok_or(HubError::NotConfigured("proxyDownload"))?;
        if !peers.knows(from) {
            return Err(HubError::AssetRefused(assets::AssetRefusal::NotAPeer));
        }
        self.fetch_asset(download_url).await
    }

    /// Fetches `download_url` for a user of this provider in a room this
    /// hub hosts (bead mimid-1wgh.14): this server's own asset URL from the
    /// store, any other after [`assets::check_url`]. The caller has
    /// checked the user may read the room.
    ///
    /// # Errors
    ///
    /// As [`Hub::proxy_download`], and [`HubError::NoSuchAsset`] for an own
    /// asset URL naming no blob.
    pub async fn fetch_asset(&self, download_url: &str) -> Result<assets::Asset, HubError> {
        self.fetch_asset_up_to(download_url, assets::MAX_ASSET_LEN)
            .await
    }

    /// [`Hub::fetch_asset`] with `limit` octets as the most a fetched
    /// body may have, for a `FetchAsset` answer that must fit one
    /// live-stream frame (bead mimid-hehk.305). proxyDownload calls
    /// [`Hub::fetch_asset`] and keeps [`assets::MAX_ASSET_LEN`].
    ///
    /// # Errors
    ///
    /// As [`Hub::fetch_asset`], with `limit` for
    /// [`assets::MAX_ASSET_LEN`].
    pub(crate) async fn fetch_asset_up_to(
        &self,
        download_url: &str,
        limit: usize,
    ) -> Result<assets::Asset, HubError> {
        if let Some(blob_id) = self
            .base_url
            .as_ref()
            .and_then(|base| assets::local_asset_id(base, download_url))
        {
            let body = self
                .store
                .asset(&blob_id)
                .await?
                .ok_or(HubError::NoSuchAsset)?;
            if body.len() > limit {
                return Err(HubError::AssetTooLarge);
            }
            return Ok(assets::Asset {
                content_type: Some("application/octet-stream".to_owned()),
                body,
            });
        }
        let peers = self
            .peers
            .as_ref()
            .ok_or(HubError::NotConfigured("proxyDownload"))?;
        let url = assets::check_url(peers, download_url).map_err(HubError::AssetRefused)?;
        assets::fetch_up_to(self.asset_client.as_ref(), url, limit).await
    }

    /// Recognises `base_url`'s asset URLs as this server's own, served
    /// from the store ([`Hub::fetch_asset`]; bead mimid-1wgh.14).
    #[must_use]
    pub fn with_base_url(mut self, base_url: BaseUrl) -> Self {
        self.base_url = Some(base_url);
        self
    }

    /// The client this hub reaches its peers with, if it has one.
    pub fn peers(&self) -> Option<&PeerClient> {
        self.peers.as_ref()
    }

    /// Gives the hub the server of keyMaterial for users of this provider,
    /// which it calls after its own checks (decision mimid-1wgh.7.11).
    #[must_use]
    pub fn with_local_key_material(mut self, local: Arc<dyn LocalKeyMaterial>) -> Self {
        self.local_key_material = Some(local);
        self
    }

    /// Wakes the fanout worker, if the hub has one.
    fn wake_fanout(&self) {
        if let Some(fanout) = &self.fanout {
            fanout.wake();
        }
    }

    /// The domain of the provider this hub serves.
    pub fn domain(&self) -> &Domain {
        &self.domain
    }

    /// The hub's clock now, milliseconds since the UNIX epoch: the time
    /// it stamps acceptances with, and so the one an outbox row's age is
    /// measured against.
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// The code points under which hosted rooms' `did_webvh` leaves are
    /// checked ([`HubRequirements::did_webvh`]).
    pub fn did_webvh_code_points(&self) -> CodePoints {
        self.requirements.did_webvh
    }

    /// The hub's Ed25519 public key: the only `external_senders` entry and
    /// the `franking_agent` key of every hosted room (decision
    /// mimid-1wgh.6.18).
    pub fn signature_public_key(&self) -> &[u8; 32] {
        self.signing_key.public()
    }

    /// The hub's HPKE public key, which a room's `external_receivers`
    /// must name for the hub to read its SemiPrivateMessage handshakes
    /// (semiprivatemessage-08 §3).
    ///
    /// The hub does not put itself there; the creating client does, from
    /// this key.
    pub fn hpke_public_key(&self) -> &[u8] {
        self.signing_key.hpke_public()
    }

    /// The hub's own `ExternalReceiverRef`: the hash of its
    /// `ExternalReceiver` entry (semiprivatemessage-08 §3), which is how
    /// a sender names the hub's copy of a message's keys.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::Encode`] if the entry cannot be encoded.
    pub fn external_receiver_ref(&self) -> Result<Vec<u8>, HubError> {
        room::hub_receiver_entry(self.signing_key.hpke_public(), &self.domain)?
            .reference()
            .map_err(HubError::Encode)
    }

    /// Unseals the hub's copy of a SemiPrivateMessage's per-message keys
    /// (semiprivatemessage-08 §3.1).
    ///
    /// The keys open the message's `ciphertext`; the nonce to use is
    /// `PerMessageKeyAndNonces::guarded_nonce`. Most callers want
    /// [`Hub::read_semiprivate`], which does the whole of §3.3.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::Encode`] if the hub's own entry cannot be
    /// encoded, and [`HubError::Unseal`] if the message is not addressed
    /// to the hub or does not decrypt. Neither is a reason to treat the
    /// group as broken: a member may address a message elsewhere.
    pub fn unseal_semiprivate(
        &self,
        message: &mimi_mls::wire::SemiPrivateMessage,
    ) -> Result<mimi_mls::wire::PerMessageKeyAndNonces, HubError> {
        let reference = self.external_receiver_ref()?;
        message
            .unseal_keys(&reference, self.signing_key.hpke_private())
            .map_err(HubError::Unseal)
    }

    /// Reads a SemiPrivateMessage handshake sent to the room
    /// `room_id`, as the room's external receiver
    /// (semiprivatemessage-08 §3.3).
    ///
    /// The GroupContext and the sender's signature key both come from
    /// the hub's own view of the group, never from the message: the
    /// sealed keys name a leaf index, and this looks that leaf up in the
    /// ratchet tree the hub holds.
    ///
    /// What comes back is a Proposal or a Commit to be validated exactly
    /// as a PublicMessage handshake would be, the hub having learned
    /// nothing else from the frame.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::NoSuchRoom`] if the room is unknown,
    /// [`HubError::WrongGroup`] or [`HubError::WrongEpoch`] if the frame
    /// names another group or epoch (RFC 9420 §6),
    /// [`HubError::Encode`] if the hub's own entry cannot be encoded,
    /// [`HubError::Mls`] if the hub's group state cannot produce a
    /// GroupContext, and [`HubError::Unseal`] if the message is not
    /// addressed to the hub, does not decrypt, fails either hash, or
    /// carries a signature that does not verify.
    pub async fn read_semiprivate(
        &self,
        room_id: &str,
        message: &mimi_mls::wire::SemiPrivateMessage,
    ) -> Result<mimi_mls::wire::Opened, HubError> {
        let reference = self.external_receiver_ref()?;
        let _gate = self.gate.read().await;
        let held = self.hold(room_id).await?;
        let room = held.get()?;
        // RFC 9420 §6 makes these receiver checks a MUST, and the frame
        // carries both in the clear. Without them the hub accepts a
        // member's handshake whatever group and epoch it names. The
        // signature still binds it to this room, because the hub's own
        // GroupContext goes into the FramedContentTBS, but a mismatch
        // would surface as a content-hash failure and `Opened` carries
        // neither field for a caller to check afterwards.
        if message.group_id.as_slice() != room.observer.group_id() {
            return Err(HubError::WrongGroup);
        }
        if message.epoch != room.observer.epoch() {
            return Err(HubError::WrongEpoch {
                expected: room.observer.epoch(),
                found: message.epoch,
            });
        }
        let group_context = room.observer.group_context().map_err(HubError::Mls)?;
        let keys = room.observer.member_signature_keys();
        message
            .open_as_external_receiver(
                &reference,
                self.signing_key.hpke_private(),
                &group_context,
                |leaf| {
                    keys.iter()
                        .find(|(index, _)| *index == leaf)
                        .map(|(_, key)| key.clone())
                },
            )
            .map_err(HubError::Unseal)
    }

    /// The hub's TLS-encoded `ExternalSender` (RFC 9420 §12.1.8.1): its
    /// `SignaturePublicKey` followed by the BasicCredential whose identity
    /// is `mimi://<hub domain>` (decisions mimid-1wgh.6.35,
    /// mimid-1wgh.12.37). It is the only `external_senders` entry a hosted
    /// room may carry.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::Encode`] if the encoding fails, which a domain
    /// accepted by [`Domain`] cannot cause.
    pub fn hub_sender(&self) -> Result<Vec<u8>, HubError> {
        let (key, credential) = room::hub_sender(self.signature_public_key(), &self.domain)?;
        Ok([key, credential].concat())
    }

    /// Starts hosting the room `room_id` for the group a client created
    /// (in-process API for mimid-1wgh.12.4).
    ///
    /// `group_info` is a TLS-encoded `MLSMessage` carrying a GroupInfo,
    /// and `ratchet_tree` the group's TLS-encoded ratchet tree. `creator`
    /// is the creating user's URI. The group is verified as
    /// [`Observer::from_group_info`] does, and then checked against the
    /// hub's rules: the group uses ciphersuite 1 (decision mimid-1wgh.23),
    /// `room_id` is under this provider's domain (decision
    /// mimid-1wgh.6.36), `external_senders` is exactly the hub, the
    /// `franking_agent` component names the hub, both with the hub's key
    /// and the credential `mimi://<hub domain>` (decision
    /// mimid-1wgh.6.35), and the
    /// participant list lists `creator` and every member's credential
    /// identity, and the group must carry a valid `base_room_policy`
    /// (decision mimid-1wgh.6.57). Every policy component
    /// (`base_room_policy`, `participant_list`, `roles_list` and
    /// `preauth_list`) must decode with the decoder every later request
    /// uses, so that a hosted room always has readable policy state
    /// (decision mimid-1wgh.6.51; bead mimid-hehk.51). A
    /// `room_metadata`, which is optional, must decode and name `room_id`,
    /// byte for byte, as its `room_uri` (decision mimid-1wgh.351 as
    /// amended). The GroupInfo must not carry a ratchet_tree extension
    /// (decision mimid-1wgh.6.11).
    ///
    /// The bytes are stored as received.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::InvalidRoomId`] or [`HubError::ForeignRoom`] for
    /// a bad `room_id`, [`HubError::RoomExists`] or
    /// [`HubError::GroupExists`] if the room or its group is already
    /// hosted (a closed room's ID included, and one the idle sweep
    /// deleted with a tombstone), [`HubError::InvalidGroupInfo`] if the
    /// group fails MLS validation, [`HubError::UnsupportedCipherSuite`],
    /// [`HubError::GroupInfoHasRatchetTree`],
    /// [`HubError::WrongExternalSenders`],
    /// [`HubError::WrongExternalReceivers`],
    /// [`HubError::MissingExternalReceivers`],
    /// [`HubError::InvalidRequiredWireFormats`],
    /// [`HubError::MissingFrankingAgent`],
    /// [`HubError::WrongFrankingAgent`],
    /// [`HubError::FrankAadNotRequired`],
    /// [`HubError::MissingBaseRoomPolicy`],
    /// [`HubError::InvalidBaseRoomPolicy`],
    /// [`HubError::MissingParticipantList`],
    /// [`HubError::InvalidParticipantList`],
    /// [`HubError::InvalidRolesList`],
    /// [`HubError::InvalidPreauthList`],
    /// [`HubError::InvalidPolicyComponent`],
    /// [`HubError::CreatorNotListed`], [`HubError::MemberNotListed`],
    /// [`HubError::InvalidRoomMetadata`] or [`HubError::RoomUriNotRoomId`]
    /// if it breaks a hub rule (the callers classify all of these with
    /// [`HubError::is_group_refusal`]), [`HubError::ParentNotHosted`] or
    /// [`HubError::NotInParent`] if it is a parent-dependent room this hub
    /// cannot host under room-policy-04 §5, [`HubError::OverQuota`] if
    /// `creator` is alone in as many rooms here as [`solo_room_cap`]
    /// allows, and [`HubError::MlsStore`], [`HubError::Mls`],
    /// [`HubError::GroupContext`] or [`HubError::Store`] for internal
    /// failures. Nothing is stored on
    /// error.
    pub async fn create_room(
        &self,
        room_id: &str,
        creator: &[u8],
        group_info: &[u8],
        ratchet_tree: &[u8],
    ) -> Result<(), HubError> {
        room::check_room_id(room_id, &self.domain)?;
        let _gate = self.gate.read().await;
        if self.rooms.slot(room_id).is_some() {
            return Err(HubError::RoomExists);
        }
        // A closed room's ID stays taken: its log and fanout sequences are
        // kept under it (decision mimid-1wgh.374). An idle-closed room's
        // rows are gone; its tombstone keeps the ID (bead
        // mimid-hehk.335).
        if self.store.room_closed_at(room_id).await?.is_some()
            || self.store.room_tombstone(room_id).await?.is_some()
        {
            return Err(HubError::RoomExists);
        }
        let mls_store = mimi_mls::Store::open_in_memory().map_err(HubError::MlsStore)?;
        let ObserverStart { mut observer, .. } =
            Observer::from_group_info(&mls_store, group_info, Some(ratchet_tree))
                .map_err(HubError::InvalidGroupInfo)?;
        // draft-atwood-mls-didwebvh-credential-01 §Group Consistency Rules:
        // the hub checks them on every Commit, starting with the group as
        // it is (bead mimid-1wgh.4.81.18).
        observer
            .enforce_did_webvh(self.requirements.did_webvh)
            .map_err(HubError::InvalidGroupInfo)?;
        // Decision mimid-1wgh.23: ciphersuite 1 only.
        let cipher_suite = u16::from(submit::cipher_suite(&observer)?);
        if cipher_suite != SUITE_1 {
            return Err(HubError::UnsupportedCipherSuite { cipher_suite });
        }
        room::check_no_embedded_tree(group_info)?;
        room::check_group(
            &observer,
            self.signing_key.public(),
            self.signing_key.hpke_public(),
            &self.domain,
            creator,
            self.requirements,
            &self.limits,
        )?;
        room::check_room_metadata(&observer, room_id)?;
        // Bead mimid-hehk.51: the policy components the checks above do
        // not decode (roles_list and preauth_list) must decode with the
        // decoder every later request uses, before the room ID is
        // reserved or anything is stored.
        room::check_policy_state(&observer, room_id)?;
        // The checks against the other rooms and the reservation of the
        // room ID are one hold of the map, so two creations of one room
        // or of one group cannot both pass.
        let slot = {
            let map = self.rooms.map();
            if map.contains_key(room_id) {
                return Err(HubError::RoomExists);
            }
            if map
                .values()
                .any(|entry| entry.facts.group_id == observer.group_id())
            {
                return Err(HubError::GroupExists);
            }
            room::check_parent(&map, room_id, &observer)?;
            // Bead mimid-hehk.302: the new room has the creator alone in
            // it, so it must fit under the creator's cap.
            let (alone, shared) = registry::rooms_of(&map, creator);
            let cap = solo_room_cap(shared);
            if alone >= cap {
                return Err(HubError::OverQuota { alone, cap });
            }
            drop(map);
            self.rooms
                .reserve(room_id, registry::RoomFacts::of(&observer, room_id))
        };

        let snapshot = RoomSnapshot {
            room_id: room_id.to_owned(),
            group_id: observer.group_id().to_vec(),
            epoch: observer.epoch(),
            group_info: group_info.to_vec(),
            ratchet_tree: ratchet_tree.to_vec(),
            created_at: self.clock.now_ms(),
        };
        if let Err(error) = self.store.insert_room(&snapshot, creator).await {
            self.rooms.remove(room_id, &slot);
            return Err(error.into());
        }
        // The one room_created: every path that makes a room reaches
        // here, so a count by this name is the number of rooms made
        // (bead mimid-hehk.215). `creator` is the caller the stream
        // used to log its own, now duplicate, line.
        tracing::info!(
            name: "room_created",
            room_id,
            user = %String::from_utf8_lossy(creator),
            epoch = snapshot.epoch,
            "room created"
        );
        registry::Held::lock(slot).await.fill(Room {
            mls_store,
            observer,
            pending: Vec::new(),
            app_data: PendingAppData::default(),
            policy_pending: Vec::new(),
            last_accepted_at: 0,
        });
        Ok(())
    }

    /// The public state of the hosted room `room_id`.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::NoSuchRoom`] if the room is not hosted here, and
    /// [`HubError::Mls`] if the state cannot be encoded.
    pub async fn public_state(&self, room_id: &str) -> Result<PublicState, HubError> {
        let _gate = self.gate.read().await;
        let held = self.hold(room_id).await?;
        let room = held.get()?;
        Ok(PublicState {
            epoch: room.observer.epoch(),
            group_context: room.observer.group_context().map_err(HubError::Mls)?,
            ratchet_tree: room.observer.ratchet_tree().map_err(HubError::Mls)?,
        })
    }

    /// A summary of every hosted room and every room an operator closed,
    /// or only of `room_id` when given (empty if it is neither), ordered
    /// by room ID. A closed room is summarized from its stored state,
    /// rebuilt for the purpose, with its `closed_at` (decision
    /// mimid-1wgh.374). A room the idle sweep closed keeps only a
    /// tombstone and has no state to summarize (bead mimid-hehk.335),
    /// so it is not listed.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::Store`] if the closed rooms cannot be read.
    pub async fn room_summaries(
        &self,
        room_id: Option<&str>,
    ) -> Result<Vec<RoomSummary>, HubError> {
        let _gate = self.gate.read().await;
        let mut summaries = Vec::new();
        // One room at a time: a summary waits for that room's lock only.
        for (id, slot) in self.rooms.slots() {
            if room_id.is_some_and(|wanted| wanted != id.as_str()) {
                continue;
            }
            let held = registry::Held::lock(slot).await;
            let Ok(room) = held.get() else {
                continue;
            };
            summaries.push(summary(&id, &room.observer, None));
        }
        let closed = self.store.closed_rooms().await?;
        for (snapshot, closed_at) in closed {
            if room_id.is_some_and(|wanted| wanted != snapshot.room_id) {
                continue;
            }
            summaries.push(self.closed_summary(&snapshot, closed_at).await);
        }
        summaries.sort_by(|a, b| a.room_id.cmp(&b.room_id));
        Ok(summaries)
    }

    /// Whether `target_user` and `requester` are contacts for a
    /// keyMaterial request in `room_id` (decision mimid-1wgh.369): the
    /// target's provider is this hub's provider, this hub hosts the
    /// room, and its current `participant_list` names both users. This
    /// is one room lookup; nothing is stored and no other room counts.
    pub(crate) async fn contact_allowed(
        &self,
        target_user: &str,
        requester: &str,
        room_id: &str,
    ) -> bool {
        let target = normalized_for_lookup(target_user, "targetUser");
        if identity_domain(target.as_bytes()).as_ref() != Some(&self.domain) {
            return false;
        }
        let requester = normalized_for_lookup(requester, "requestingUser");
        let room_id = normalized_for_lookup(room_id, "roomId");
        let _gate = self.gate.read().await;
        let Ok(held) = self.hold(room_id.as_ref()).await else {
            return false;
        };
        let Ok(room) = held.get() else {
            return false;
        };
        let Some(participants) = summary(room_id.as_ref(), &room.observer, None).participants
        else {
            return false;
        };
        let mut target_listed = false;
        let mut requester_listed = false;
        for (user, _) in participants {
            let Ok(user) = std::str::from_utf8(&user) else {
                continue;
            };
            let user = normalized_for_lookup(user, "participant");
            target_listed |= user == target.as_ref();
            requester_listed |= user == requester.as_ref();
        }
        target_listed && requester_listed
    }

    /// How many distinct users of `domain` are listed in the
    /// `participant_list` (protocol-07 §7.5) of a room among `room_ids`
    /// that this hub hosts and whose list also names `user` (RFC 3986
    /// normal form). A room not hosted here, or whose list does not
    /// decode, adds nobody: the hub cannot see who is in it. The bound on
    /// a peer's open consent requests per user counts these (bead
    /// mimid-hehk.301).
    pub async fn users_sharing_room(
        &self,
        room_ids: &[String],
        user: &str,
        domain: &Domain,
    ) -> usize {
        let _gate = self.gate.read().await;
        let mut users = std::collections::BTreeSet::new();
        for room_id in room_ids {
            // One room at a time: this waits for that room's lock only.
            let Ok(held) = self.hold(room_id).await else {
                continue;
            };
            let Ok(room) = held.get() else {
                continue;
            };
            // ponytail: decodes the whole summary for its participants;
            // the target's rooms are few, and each is read once per new
            // consent request.
            let Some(participants) = summary(room_id, &room.observer, None).participants else {
                continue;
            };
            let listed: Vec<String> = participants
                .iter()
                .filter_map(|(bytes, _)| std::str::from_utf8(bytes).ok())
                .map(|text| normalized_for_lookup(text, "participant").into_owned())
                .collect();
            if !listed.iter().any(|listed| listed == user) {
                continue;
            }
            users.extend(
                listed
                    .into_iter()
                    .filter(|listed| identity_domain(listed.as_bytes()).as_ref() == Some(domain)),
            );
        }
        users.len()
    }

    /// The summary of a closed room, from its stored snapshot and pending
    /// proposals. One that cannot be rebuilt is summarized from the
    /// snapshot alone, with no members, participants or roles.
    async fn closed_summary(&self, snapshot: &RoomSnapshot, closed_at: u64) -> RoomSummary {
        let rebuilt = async {
            let pending = self
                .store
                .pending_proposals(&snapshot.room_id, snapshot.epoch)
                .await?;
            rebuild(snapshot, &pending, 0, self.requirements.did_webvh)
        }
        .await;
        match rebuilt {
            Ok(room) => summary(&snapshot.room_id, &room.observer, Some(closed_at)),
            Err(error) => {
                tracing::debug!(
                    room_id = snapshot.room_id,
                    error = &error as &dyn std::error::Error,
                    "closed room not rebuilt; summarized from its snapshot"
                );
                RoomSummary {
                    room_id: snapshot.room_id.clone(),
                    group_id: snapshot.group_id.clone(),
                    epoch: snapshot.epoch,
                    members: Vec::new(),
                    participants: None,
                    roles: None,
                    closed_at: Some(closed_at),
                }
            }
        }
    }

    /// The current display text (protocol-07 §7.6 `RoomMetaData`) of each
    /// room among `room_ids` that this hub hosts, read from the
    /// `room_metadata` component of its GroupContext, keyed by room ID. A
    /// room that is not hosted here, has no `room_metadata`, or whose
    /// `room_metadata` does not decode is left out: its name is unknown
    /// (decision mimid-1wgh.12.25).
    pub async fn room_texts<'a>(
        &self,
        room_ids: impl IntoIterator<Item = &'a str>,
    ) -> BTreeMap<String, RoomTexts> {
        // Looked up before the first await, so the caller's iterator is
        // not held across one.
        let slots: Vec<(String, Arc<registry::RoomSlot>)> = room_ids
            .into_iter()
            .filter_map(|room_id| Some((room_id.to_owned(), self.rooms.slot(room_id)?)))
            .collect();
        let _gate = self.gate.read().await;
        let mut texts = BTreeMap::new();
        for (room_id, slot) in slots {
            let held = registry::Held::lock(slot).await;
            let Some(data) = held.get().ok().and_then(|room| {
                room.observer
                    .component(mimi_protocol::component_id::ROOM_METADATA)
            }) else {
                continue;
            };
            if let Ok(metadata) = components::decode::<mimi_protocol::RoomMetaData>(
                mimi_protocol::component_id::ROOM_METADATA,
                data,
            ) {
                texts.insert(room_id, RoomTexts::from(&metadata));
            }
        }
        texts
    }

    /// protocol-07 §5.3 `POST /update/{roomId}`: validates the Commit or
    /// proposals in the TLS-encoded `UpdateRequest` `request`, checks them
    /// against room policy, logs them and enqueues their fanout. `from` is
    /// the domain of the request's `From` header.
    ///
    /// Returns the TLS-encoded `UpdateRoomResponse`: `success` with the
    /// acceptance time, `wrongEpoch` with the current epoch, or
    /// `notAllowed` with an `errorDescription` for anything refused. A
    /// retry of an accepted request gets the same response and writes
    /// nothing. The steps are listed in `update.rs`.
    ///
    /// The future must not be dropped before it ends: memory and the
    /// store would be left apart (bead mimid-hehk.25). A caller whose
    /// future can be dropped, such as an HTTP handler, runs it in a task
    /// of its own, as `to_completion` does.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::InvalidRequest`] if `request` does not decode,
    /// [`HubError::NoSuchRoom`] if the room is not hosted here, and
    /// [`HubError::Encode`], [`HubError::Mls`], [`HubError::MlsStore`],
    /// [`HubError::Rebuild`], [`HubError::SnapshotMismatch`] or
    /// [`HubError::Store`] for internal failures. Nothing is written on
    /// error, and the room's in-memory state is rebuilt from its stored
    /// state.
    ///
    /// From a peer with a [`mimi_protocol::WireProfile`] other than
    /// protocol-07 ([`Hub::with_wire_profiles`]), the request and the
    /// response are in that profile's encoding; extensions the peer sends
    /// are logged and otherwise ignored (decision mimid-1wgh.353), and a
    /// refusal carries its reason as a
    /// [`mimi_protocol::RefusalReason`] (decision mimid-1wgh.354) when
    /// the profile has extension dictionaries. To a protocol-07 peer the
    /// response is protocol-07's, unchanged. An
    /// [`mimi_protocol::GroupInfoOption::Unknown`] that the profile could
    /// skip is unusable by the hub, which needs the GroupInfo: it is
    /// [`HubError::InvalidRequest`], not an internal encoding failure
    /// (decision mimid-1wgh.389).
    pub async fn update(
        &self,
        room_id: &str,
        from: &Domain,
        request: &[u8],
    ) -> Result<Vec<u8>, HubError> {
        use mimi_mls::tls_codec::{Deserialize, Serialize};
        use mimi_protocol::{
            GroupInfoOption, HandshakeBundle, UpdateRequest, UpdateRoomResponse, WireProfile,
        };

        let profile = self.wire_profile(from);
        if profile == WireProfile::Draft07 {
            return Ok(update::update(self, room_id, from, request).await?.0);
        }
        let (decoded, extensions) =
            UpdateRequest::decode(profile, request).map_err(HubError::InvalidRequest)?;
        // Extensions190 can skip a GroupInfoOption representation it does
        // not know, but the hub needs the GroupInfo to stage the Commit.
        // Reject it as an unusable request, not as an internal encoding
        // failure (decision mimid-1wgh.389).
        if let HandshakeBundle::Commit {
            group_info_option: GroupInfoOption::Unknown { representation, .. },
            ..
        } = &decoded.bundle
        {
            return Err(HubError::InvalidRequest(
                mimi_mls::tls_codec::Error::UnknownValue(u64::from(*representation)),
            ));
        }
        if !extensions.is_empty() {
            let components: Vec<u16> = extensions
                .dictionary()
                .entries()
                .map(|(id, _)| id)
                .collect();
            let dropped = extensions.dropped();
            tracing::debug!(
                room_id,
                ?components,
                ?dropped,
                "update carries extensions; ignored"
            );
        }
        let plain = decoded.tls_serialize_detached().map_err(HubError::Encode)?;
        let (answer, reason) = update::update(self, room_id, from, &plain).await?;
        let extensions = match reason {
            Some(reason) if profile.has_extension_fields() => {
                mimi_protocol::RefusalReason::new(&reason.uri())
                    .map_err(|error| {
                        HubError::Encode(mimi_mls::tls_codec::Error::EncodingError(
                            error.to_string(),
                        ))
                    })?
                    .to_dictionary()
                    .map_err(HubError::Encode)?
            }
            _ => mimi_mls::wire::AppDataDictionary::default(),
        };
        UpdateRoomResponse::tls_deserialize_exact(&answer[..])
            .and_then(|response| response.encode(profile, &extensions))
            .map_err(HubError::Encode)
    }

    /// The encoding `domain` speaks for the messages #190 extends and
    /// for `GroupInfoOption` (PR #203, Haven DIV-12).
    pub fn wire_profile(&self, domain: &Domain) -> mimi_protocol::WireProfile {
        self.wire_profiles.get(domain).copied().unwrap_or_default()
    }

    /// Speaks `profiles`' encodings to those peers for the messages #190
    /// extends and for `GroupInfoOption` (beads mimid-1wgh.55.5,
    /// mimid-1wgh.55.8); protocol-07 to every other.
    #[must_use]
    pub fn with_wire_profiles(
        mut self,
        profiles: BTreeMap<Domain, mimi_protocol::WireProfile>,
    ) -> Self {
        self.wire_profiles = profiles;
        self
    }

    /// protocol-07 §5.4 `POST /submitMessage/{roomId}`: checks, franks and
    /// logs the application message in the TLS-encoded
    /// `SubmitMessageRequest` `request`, and enqueues it for fanout.
    /// `from` is the domain of the request's `From` header.
    ///
    /// Returns the TLS-encoded `SubmitMessageResponse`: `accepted` with the
    /// hub's frank, `epochTooOld` with the current epoch, or `notAllowed`
    /// for a message in the wrong group or a newer epoch, a `From` domain
    /// that is not the `sendingUri` domain (decision mimid-1wgh.6.9), a
    /// sender room policy refuses, or a message without a `frank_aad` Safe
    /// AAD item (decision mimid-1wgh.6.3). A retry of an accepted request
    /// gets the same response and writes nothing. The steps are listed in
    /// `submit.rs`.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::InvalidRequest`] if `request` does not decode,
    /// [`HubError::NoSuchRoom`] if the room is not hosted here, and
    /// [`HubError::Franking`], [`HubError::GroupContext`],
    /// [`HubError::Encode`], [`HubError::Mls`] or [`HubError::Store`] for
    /// internal failures. Nothing is written on error.
    pub async fn submit_message(
        &self,
        room_id: &str,
        from: &Domain,
        request: &[u8],
    ) -> Result<Vec<u8>, HubError> {
        submit::submit_message(self, room_id, from, request).await
    }

    /// protocol-07 §5.6 `POST /groupInfo/{roomId}`: checks the TLS-encoded
    /// `GroupInfoRequest` `request` and, if the requester holds a leaf of
    /// the group (a joiner whose Welcome came without the tree, decision
    /// mimid-1wgh.81) or room policy allows it an external join, answers
    /// with the room's GroupInfo, ratchet tree and pending proposals,
    /// encrypted to the requester. `from` is the domain of the request's
    /// `From` header.
    ///
    /// Returns the TLS-encoded `GroupInfoResponse`: `success`, signed by
    /// the hub's key, or `notAuthorized` for a request whose signature does
    /// not verify, whose `From` domain is not the requesting credential's
    /// domain (decision mimid-1wgh.6.9), that room policy refuses, or that
    /// carries a joining code (decision mimid-1wgh.6.13). The steps are
    /// listed in `group_info.rs`. Nothing is written.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::InvalidRequest`] if `request` does not decode,
    /// [`HubError::NoSuchRoom`] if the room is not hosted here,
    /// [`HubError::GroupInfoTooLarge`] if the response would be longer
    /// than a peer reads (decision mimid-1wgh.81), and
    /// [`HubError::Encode`], [`HubError::GroupInfoResponse`],
    /// [`HubError::SnapshotMismatch`] or [`HubError::Store`] for internal
    /// failures.
    pub async fn group_info(
        &self,
        room_id: &str,
        from: &Domain,
        request: &[u8],
    ) -> Result<Vec<u8>, HubError> {
        group_info::group_info(self, room_id, from, request).await
    }

    /// protocol-07 §5.9 `POST /reportAbuse/{roomId}`: authorizes the
    /// reporter by room policy (room-policy-04 §8.3 `canReportAbuse`;
    /// decision mimid-1wgh.57), validates the frank of every message in the
    /// TLS-encoded `AbuseReport` `request`, counts the unfranked messages
    /// of the INVENTED `abuse_extensions` component 0xF020 as unverified
    /// (decision mimid-1wgh.60) and logs the outcome. No action is taken
    /// (decision mimid-1wgh.21). `from` is the domain of the
    /// request's `From` header, which a non-empty `reportingUser` must
    /// belong to.
    ///
    /// Returns an empty body if the report is accepted. The steps are
    /// listed in `abuse.rs`.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::NoSuchRoom`] if the room is not hosted here,
    /// [`HubError::InvalidRequest`] if `request` does not decode,
    /// [`HubError::ReportNotAllowed`] if room policy does not let the
    /// reporter report, [`HubError::UnverifiedAbusiveMessage`] if a reported
    /// franked message's frank does not verify, and
    /// [`HubError::MissingFrankingAgent`] or
    /// [`HubError::WrongFrankingAgent`] if the room's `franking_agent`
    /// cannot be read.
    pub async fn report_abuse(
        &self,
        room_id: &str,
        from: &Domain,
        request: &[u8],
    ) -> Result<Vec<u8>, HubError> {
        abuse::report_abuse(self, room_id, from, request).await
    }

    /// `POST /catchUp/{roomId}`: the fanout `from` missed, after the
    /// sequence it holds (docs/design/mimi-catchup.md §5; INVENTED, NOT
    /// FROM SPEC, bead mimid-1wgh.37.104). See `hub::catchup`.
    ///
    /// # Errors
    ///
    /// [`HubError::InvalidRequest`] if the body does not decode and
    /// [`HubError::CatchUpCorrupt`] if a fanout this hub stored cannot
    /// be read back.
    ///
    /// A REFUSAL IS NOT AN ERROR HERE. An unknown room, a requester that
    /// may not be served, and a range older than this hub holds are all
    /// `Ok` answers carrying a
    /// [`CatchUpResponseCode`](mimi_protocol::CatchUpResponseCode),
    /// because an HTTP status can be produced by something that is not
    /// the hub and an out-of-window answer makes a follower tell its
    /// users history is permanently missing (bead
    /// mimid-1wgh.37.104.14).
    pub async fn catch_up(
        &self,
        room_id: &str,
        from: &Domain,
        request: &[u8],
    ) -> Result<Vec<u8>, HubError> {
        catchup::catch_up(self, room_id, from, request).await
    }

    /// protocol-07 §5.2 `POST /keyMaterial/{targetUser}`, proxied for a
    /// hosted room to the provider of `target_user`, the percent-decoded
    /// path value (protocol-07 §3.3; decision mimid-1wgh.6.20), or served
    /// in-process if `target_user` is a user of this provider (decision
    /// mimid-1wgh.7.11). `from` is the domain of the request's `From`
    /// header.
    ///
    /// Returns the target provider's TLS-encoded `KeyMaterialResponse` as
    /// received, or a `noConsent` response if the hub refuses the request.
    /// The steps are listed in `key_material.rs`.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::InvalidRequest`] if `request` does not decode,
    /// [`HubError::NoSuchRoom`] if its `roomId` is not hosted here,
    /// [`HubError::NotConfigured`] if `target_user` is a user of this
    /// provider and the hub has no [`LocalKeyMaterial`],
    /// [`HubError::LocalKeyMaterial`] if that fails, [`HubError::Peer`] if
    /// the target provider cannot be
    /// reached or refuses the request, [`HubError::InvalidPeerResponse`] if
    /// its response does not decode, and [`HubError::Encode`] for internal
    /// failures.
    pub async fn key_material(
        &self,
        target_user: &str,
        from: &Domain,
        request: &[u8],
    ) -> Result<Vec<u8>, HubError> {
        key_material::key_material(self, target_user, from, request, &[]).await
    }

    /// As [`Hub::key_material`], for a request that already names
    /// `requested`, the component IDs of its required components entry
    /// (INVENTED, NOT FROM SPEC; decision mimid-1wgh.355). The hub asks
    /// the target for KeyPackages listing those and the ones the room's
    /// GroupContext requires.
    ///
    /// # Errors
    ///
    /// As for [`Hub::key_material`].
    pub async fn key_material_requiring(
        &self,
        target_user: &str,
        from: &Domain,
        request: &[u8],
        requested: &[u16],
    ) -> Result<Vec<u8>, HubError> {
        key_material::key_material(self, target_user, from, request, requested).await
    }
}

/// Rebuilds a room's Observer from its snapshot and replays its stored
/// `pending` proposals, in hub order (decision mimid-1wgh.6.6).
/// [`Observer::from_group_info`] sets the leaf lifetime policy to Skip
/// itself, so leaves that expired while the hub was down still load.
impl Hub {
    /// Runs `statement` against the database and rebuilds the rooms this
    /// hub holds (bead mimid-1wgh.172.4). INVENTED, NOT FROM SPEC.
    ///
    /// Gives back the rows it changed and how many rooms this hub holds
    /// afterwards.
    ///
    /// A hub keeps every room it serves in memory, rebuilt once when it
    /// opens, so a write straight into the database would leave it
    /// serving the view from before. That is why this is a method of the
    /// hub's and not of the store's: it takes the lock that serializes
    /// every hub write, runs the statement, and rebuilds the rooms from
    /// what the database now says, all before another request is served.
    /// An operator therefore cannot leave a running server disagreeing
    /// with its own database -- what they can do is write something the
    /// rebuild then refuses, which is a [`HubError::Rebuild`] and leaves
    /// this hub with no rooms until the write is undone.
    ///
    /// # Errors
    ///
    /// [`HubError::Store`] if the statement cannot be run, and
    /// [`HubError::Rebuild`] if a room no longer rebuilds afterwards.
    pub async fn admin_statement(&self, statement: &str) -> Result<(u64, usize), HubError> {
        // Every room still: each request holds the gate for reading.
        let _gate = self.gate.write().await;
        let changed = self.store.run_statement(statement).await?;
        let rooms = match rebuild_rooms(&self.store, self.requirements).await {
            Ok(rooms) => self.rooms.replace(rooms),
            Err(error) => {
                self.rooms.replace(BTreeMap::new());
                return Err(error);
            }
        };
        tracing::info!(
            name: "admin_statement_ran",
            rows = changed,
            rooms,
            tables = crate::store::dump::invariants(statement).len(),
            "an operator ran a statement through the local listener and the hub's rooms \
             were rebuilt"
        );
        Ok((changed, rooms))
    }

    /// The room `room_id`, held: its lock taken. The caller holds the
    /// gate for reading.
    ///
    /// # Errors
    ///
    /// [`HubError::NoSuchRoom`] if the room is not hosted here, is being
    /// created, or was dropped after a failed rebuild.
    async fn hold(&self, room_id: &str) -> Result<registry::Held, HubError> {
        let slot = self.rooms.slot(room_id).ok_or(HubError::NoSuchRoom)?;
        let mut held = registry::Held::lock(slot).await;
        held.room()?;
        Ok(held)
    }

    /// Test only (feature `test-no-fsync`): holds the room `room_id` as a
    /// request does while it works on it, until the returned value is
    /// dropped, so that a test can see what waits for it and what does
    /// not (bead mimid-1wgh.6.85).
    ///
    /// # Errors
    ///
    /// [`HubError::NoSuchRoom`] if the room is not hosted here.
    #[cfg(any(test, feature = "test-no-fsync"))]
    #[doc(hidden)]
    pub async fn hold_room_for_test(&self, room_id: &str) -> Result<impl Send + '_, HubError> {
        let gate = self.gate.read().await;
        let held = self.hold(room_id).await?;
        Ok((gate, held))
    }

    /// As [`Hub::hold`], for a request that writes the room: an update or
    /// a submitMessage, from a peer or from a user of this provider. The
    /// room's admission queue decides first, before the request is
    /// decoded (`crate::admission`; decision mimid-1wgh.361): a room whose
    /// writes have waited longer than the target for an interval, or
    /// that has its ceiling of writes waiting, refuses.
    ///
    /// # Errors
    ///
    /// As [`Hub::hold`], and [`HubError::Busy`] if the room refuses.
    async fn hold_for_write(&self, room_id: &str) -> Result<registry::Held, HubError> {
        let slot = self.rooms.slot(room_id).ok_or(HubError::NoSuchRoom)?;
        let limits = &self.admission;
        let waiting = slot
            .queue
            .arrive(limits.room_waiting, limits)
            .map_err(|refused| busy(room_id, refused))?;
        let mut held = registry::Held::lock(Arc::clone(&slot)).await;
        waiting
            .admitted(limits)
            .map_err(|refused| busy(room_id, refused))?;
        held.room()?;
        Ok(held)
    }
}

/// What the operator sees of the room `room_id`, as `observer` holds it.
fn summary(room_id: &str, observer: &Observer, closed_at: Option<u64>) -> RoomSummary {
    let participants = observer
        .component(mimi_protocol::component_id::PARTICIPANT_LIST)
        .and_then(|data| {
            components::decode::<mimi_protocol::ParticipantListData>(
                mimi_protocol::component_id::PARTICIPANT_LIST,
                data,
            )
            .ok()
        })
        .map(|list| {
            list.participants
                .into_iter()
                .map(|pair| (pair.user, pair.role_index))
                .collect()
        });
    let roles = observer
        .component(mimi_room_policy::component_id::ROLES_LIST)
        .and_then(|data| {
            components::decode::<mimi_room_policy::RoleData>(
                mimi_room_policy::component_id::ROLES_LIST,
                data,
            )
            .ok()
        })
        .map(|data| {
            data.roles
                .into_iter()
                .map(|role| (role.role_index, role.role_name))
                .collect()
        });
    RoomSummary {
        room_id: room_id.to_owned(),
        group_id: observer.group_id().to_vec(),
        epoch: observer.epoch(),
        members: observer.members(),
        participants,
        roles,
        closed_at,
    }
}

/// Every stored room rebuilt, as [`Hub::open_with_requirements`] does at
/// start and [`Hub::admin_statement`] does again after a write that went
/// round the hub. A closed room is not: it stays out of the hub
/// ([`Hub::close_room`]; decision mimid-1wgh.374).
async fn rebuild_rooms(
    store: &Store,
    requirements: HubRequirements,
) -> Result<BTreeMap<String, Room>, HubError> {
    let mut rooms = BTreeMap::new();
    for snapshot in store.rooms().await? {
        let pending = store
            .pending_proposals(&snapshot.room_id, snapshot.epoch)
            .await?;
        let last_accepted_at = last_accepted_at(store, &snapshot.room_id).await?;
        let room = rebuild(
            &snapshot,
            &pending,
            last_accepted_at,
            requirements.did_webvh,
        )?;
        // Bead mimid-jf20: a room stored before a policy was required
        // keeps being served as it is.
        if requirements.room_policy
            && room
                .observer
                .component(mimi_room_policy::component_id::BASE_ROOM_POLICY)
                .is_none()
        {
            tracing::warn!(
                name: "open_room_kept",
                room_id = snapshot.room_id,
                "a stored room has no base_room_policy and stays an open room, \
                 although new ones are refused"
            );
        }
        rooms.insert(snapshot.room_id, room);
    }
    Ok(rooms)
}

fn rebuild(
    snapshot: &RoomSnapshot,
    pending: &[Vec<u8>],
    last_accepted_at: u64,
    did_webvh: CodePoints,
) -> Result<Room, HubError> {
    let rebuild_error = |source| HubError::Rebuild {
        room_id: snapshot.room_id.clone(),
        source,
    };
    let mls_store = mimi_mls::Store::open_in_memory().map_err(HubError::MlsStore)?;
    let ObserverStart { mut observer, .. } = Observer::from_group_info(
        &mls_store,
        &snapshot.group_info,
        Some(&snapshot.ratchet_tree),
    )
    .map_err(rebuild_error)?;
    if observer.epoch() != snapshot.epoch || observer.group_id() != snapshot.group_id {
        return Err(HubError::SnapshotMismatch {
            room_id: snapshot.room_id.clone(),
        });
    }
    observer
        .enforce_did_webvh(did_webvh)
        .map_err(rebuild_error)?;
    let mut references = Vec::with_capacity(pending.len());
    let mut app_data = PendingAppData::default();
    let mut policy_pending = Vec::with_capacity(pending.len());
    for proposal in pending {
        let detail = observer
            .process_proposal(&mls_store, proposal)
            .map_err(rebuild_error)?;
        // Bead mimid-hehk.46: accepted, so room policy could read it then.
        policy_pending.push(update::pending_proposal(&detail).map_err(|_| {
            HubError::SnapshotMismatch {
                room_id: snapshot.room_id.clone(),
            }
        })?);
        // Bead mimid-1wgh.6.73: the replayed proposals were checked when
        // they were accepted, so they are recorded as they are.
        if let MlsProposal::AppDataUpdate {
            component_id,
            update,
        } = &detail.proposal
        {
            app_data.record(*component_id, update.is_none());
        }
        // A proposal sent on its own always has a ProposalRef.
        let reference = detail.reference.ok_or_else(|| HubError::SnapshotMismatch {
            room_id: snapshot.room_id.clone(),
        })?;
        references.push(reference);
    }
    Ok(Room {
        mls_store,
        observer,
        pending: references,
        app_data,
        policy_pending,
        last_accepted_at,
    })
}

/// The stored floor of the room `room_id`'s next `accepted_at`
/// ([`Store::last_accepted_at`]).
async fn last_accepted_at(store: &Store, room_id: &str) -> Result<u64, HubError> {
    Ok(store
        .last_accepted_at(room_id)
        .await?
        .ok_or(StoreError::Corrupt("hosted room is not stored"))?)
}

/// Replaces the held room `room_id` with one rebuilt from its stored
/// snapshot and pending proposals, undoing in-memory changes that were not
/// stored, and its facts with the rebuilt room's. If that fails, the room
/// is taken out of the hub (decision mimid-1wgh.6.58).
async fn restore_room(hub: &Hub, held: &mut registry::Held, room_id: &str) -> Result<(), HubError> {
    held.take();
    let rebuilt = async {
        let snapshot = hub
            .store
            .room(room_id)
            .await?
            .ok_or(StoreError::Corrupt("hosted room is not stored"))?;
        let pending = hub.store.pending_proposals(room_id, snapshot.epoch).await?;
        let last_accepted_at = last_accepted_at(&hub.store, room_id).await?;
        let room = rebuild(
            &snapshot,
            &pending,
            last_accepted_at,
            hub.requirements.did_webvh,
        )?;
        tracing::debug!(
            room_id,
            epoch = snapshot.epoch,
            "room rebuilt from its stored state"
        );
        Ok::<_, HubError>(room)
    }
    .await;
    match rebuilt {
        Ok(room) => {
            hub.rooms.set_facts(
                room_id,
                &held.slot,
                registry::RoomFacts::of(&room.observer, room_id),
            );
            held.fill(room);
            Ok(())
        }
        Err(error) => {
            hub.rooms.remove(room_id, &held.slot);
            Err(error)
        }
    }
}

/// The [`HubError::Busy`] of a room's refusal, counted and logged at
/// DEBUG: a refusal is the hub working as designed.
fn busy(room_id: &str, refused: crate::admission::Refused) -> HubError {
    crate::metrics::instruments()
        .admission_refusals
        .add(1, &[opentelemetry::KeyValue::new("queue", "room")]);
    tracing::debug!(
        room_id,
        retry_after_s = refused.retry_after_s,
        "write refused: the room's queue is over its target"
    );
    HubError::Busy {
        retry_after_s: refused.retry_after_s,
    }
}

/// An error from the hub.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HubError {
    /// The room's writes have waited too long, or too many wait, or (a
    /// submitMessage) the same request's first copy is accepted and its
    /// write not yet committed: ask again after `retry_after_s` seconds
    /// (`crate::admission`; decision mimid-1wgh.361; bead
    /// mimid-1wgh.6.94). Nothing was written.
    #[error("the room is busy; retry after {retry_after_s} s")]
    Busy {
        /// The jittered delay to give the requester, in seconds.
        retry_after_s: u64,
    },
    /// The room is not hosted here.
    #[error("no such room")]
    NoSuchRoom,
    /// The user is not in the room's participant list (operator remove or
    /// ban, bead mimid-1wgh.47.5).
    #[error("user is not a participant of the room")]
    NotListed,
    /// The room's `external_senders` does not name this hub, so it cannot
    /// propose in the room.
    #[error("the hub is not the room's external sender")]
    NotExternalSender,
    /// An operator close ([`Hub::close_room`]) of a room with a member
    /// left who could commit its pending proposals (decision
    /// mimid-1wgh.374). INVENTED, NOT FROM SPEC.
    #[error("the room is not abandoned: a member is left who could commit")]
    NotAbandoned,
    /// A room creation by a user who is already the only member of
    /// `alone` hosted rooms, `cap` being all they may be
    /// ([`solo_room_cap`]; bead mimid-hehk.302). INVENTED, NOT FROM
    /// SPEC. Nothing was written.
    #[error("the creator is alone in {alone} rooms here, the most allowed being {cap}")]
    OverQuota {
        /// The hosted rooms the creator is the only member of.
        alone: usize,
        /// The most they may be.
        cap: usize,
    },
    /// An operator close ([`Hub::close_room`]) of a room closed already
    /// (decision mimid-1wgh.374), or a room the idle sweep closed and
    /// left a tombstone for (bead mimid-hehk.335). INVENTED, NOT FROM
    /// SPEC.
    #[error("the room is closed already")]
    RoomClosed,
    /// This hub was built without the part the endpoint needs: a peer
    /// client, a relay or a source of KeyPackages. Every endpoint is
    /// implemented; the `mimid` binary always supplies these, so only an
    /// embedder or a test meets this. The answer stays `501`, which from
    /// the peer's side is what happened: this provider does not serve
    /// the endpoint.
    #[error("{0} is not configured")]
    NotConfigured(&'static str),
    /// A proxyDownload request refused before any fetch (protocol-07
    /// §5.10.2).
    #[error("proxyDownload refused")]
    AssetRefused(#[source] assets::AssetRefusal),
    /// The asset provider failed or answered with an HTTP error
    /// (`4xx` or `5xx`).
    #[error("the asset provider failed")]
    AssetFetch(#[source] reqwest::Error),
    /// The asset provider answered a redirect, which is not followed
    /// ([`assets::client_builder`]), or another non-success status.
    #[error("the asset provider answered {0}")]
    AssetStatus(u16),
    /// The asset is larger than [`assets::MAX_ASSET_LEN`].
    #[error("the asset is too large")]
    AssetTooLarge,
    /// An asset URL of this server names no blob (bead mimid-1wgh.14).
    #[error("no such asset")]
    NoSuchAsset,
    /// The request body does not decode.
    #[error("undecodable request")]
    InvalidRequest(#[source] mimi_mls::tls_codec::Error),
    /// The room ID is not a non-empty URI.
    #[error("invalid room ID")]
    InvalidRoomId,
    /// The room ID names a room under another provider's domain (decision
    /// mimid-1wgh.6.36).
    #[error("room ID is not under this provider's domain")]
    ForeignRoom,
    /// The room is already hosted.
    #[error("room already exists")]
    RoomExists,
    /// The room's MLS group is already hosted under another room ID.
    #[error("MLS group already hosted")]
    GroupExists,
    /// The GroupInfo carries a ratchet_tree extension (decision
    /// mimid-1wgh.6.11).
    #[error("the GroupInfo embeds a ratchet_tree extension")]
    GroupInfoHasRatchetTree,
    /// The groupInfo response, with the room's ratchet tree in it, would
    /// be longer than [`crate::http::MAX_BODY_LEN`], which is all a peer
    /// reads (decisions mimid-1wgh.6.67, mimid-1wgh.81).
    #[error("the GroupInfo and ratchet tree are too large for one response ({len} octets)")]
    GroupInfoTooLarge {
        /// The length of the response the hub would have sent.
        len: usize,
    },
    /// The GroupInfo or ratchet tree failed MLS validation.
    #[error("invalid GroupInfo or ratchet tree")]
    InvalidGroupInfo(#[source] ObserverError),
    /// The group uses a ciphersuite other than 1, the only one supported
    /// (decision mimid-1wgh.23).
    #[error("ciphersuite {cipher_suite:#06x} is not supported")]
    UnsupportedCipherSuite {
        /// The group's ciphersuite.
        cipher_suite: u16,
    },
    /// `external_senders` is missing, malformed, or not exactly the hub's
    /// key and credential (protocol-07 §7.4; decisions mimid-1wgh.4.21,
    /// mimid-1wgh.6.35).
    #[error("external_senders is not exactly the hub")]
    WrongExternalSenders,
    /// `external_receivers` is present but malformed, or names anyone but
    /// the hub (semiprivatemessage-08 §3; decision mimid-1wgh.4.79.4 for
    /// why it is a component).
    ///
    /// A second external receiver would read every handshake of the room
    /// with nothing in the room's policy saying who it is.
    #[error("external_receivers is not exactly the hub")]
    WrongExternalReceivers,
    /// The group requires the semiprivate wire format but lists no
    /// external receiver (semiprivatemessage-08 §3).
    ///
    /// Both are needed for SemiPrivateMessage to be used. With no
    /// receiver the format would carry handshakes nobody outside the
    /// group can read, which is what PrivateMessage already does.
    #[error("required_wire_formats requires SemiPrivateMessage but no external receiver is listed")]
    MissingExternalReceivers,
    /// The GroupContext's `required_wire_formats` extension
    /// (mls-extensions-11 §7.1.3) does not decode, or lists more than
    /// [`mimi_mls::wire::MAX_WIRE_FORMATS`] formats.
    ///
    /// This is the one client-caused failure that reaches
    /// [`HubError::Mls`] elsewhere: `Observer::required_wire_formats`
    /// returns an [`ObserverError`] for it, but during `create_room` the
    /// extension is bytes the creator chose, so it is a refusal, not an
    /// internal failure (bead mimid-hehk.105).
    #[error("malformed required_wire_formats extension")]
    InvalidRequiredWireFormats(#[source] ObserverError),
    /// A SemiPrivateMessage names a group other than the room's
    /// (RFC 9420 §6).
    #[error("the message names another group")]
    WrongGroup,
    /// A SemiPrivateMessage names an epoch other than the room's current
    /// one (RFC 9420 §6).
    #[error("the message names epoch {found}, the room is at {expected}")]
    WrongEpoch {
        /// The room's current epoch.
        expected: u64,
        /// The epoch the message names.
        found: u64,
    },
    /// The hub could not read its copy of a SemiPrivateMessage's keys
    /// (semiprivatemessage-08 §3.1).
    #[error("the hub could not unseal the message's keys")]
    Unseal(#[source] mimi_mls::wire::UnsealError),
    /// The group has no `franking_agent` component (decision
    /// mimid-1wgh.6.3).
    #[error("no franking_agent component")]
    MissingFrankingAgent,
    /// The `franking_agent` component is malformed or does not name the
    /// hub's key and credential (decisions mimid-1wgh.6.3,
    /// mimid-1wgh.6.18, mimid-1wgh.6.35).
    #[error("franking_agent is not the hub")]
    WrongFrankingAgent,
    /// The GroupContext does not require `frank_aad` (0x0020) as a Safe AAD
    /// component, although the hub refuses every message without a
    /// frank_aad item (rohanmahy on mimi-protocol#166; protocol-07 §5.4.1;
    /// bead mimid-1wgh.6.74).
    #[error("the group does not require frank_aad as a Safe AAD component")]
    FrankAadNotRequired,
    /// The group has no `base_room_policy` component (decision
    /// mimid-1wgh.6.57).
    #[error("no base_room_policy component")]
    MissingBaseRoomPolicy,
    /// The `base_room_policy` component does not decode (decision
    /// mimid-1wgh.6.57).
    #[error("malformed base_room_policy component")]
    InvalidBaseRoomPolicy(#[source] components::ComponentError),
    /// The group has no `participant_list` component.
    #[error("no participant_list component")]
    MissingParticipantList,
    /// The `participant_list` component is malformed.
    #[error("malformed participant_list component")]
    InvalidParticipantList(#[source] mimi_mls::tls_codec::Error),
    /// The `roles_list` component does not decode (room-policy-04 §3).
    #[error("malformed roles_list component")]
    InvalidRolesList(#[source] components::ComponentError),
    /// The `preauth_list` component does not decode (room-policy-04 §4).
    #[error("malformed preauth_list component")]
    InvalidPreauthList(#[source] components::ComponentError),
    /// A component `state::room_state` reads that has no error of its
    /// own does not decode.
    #[error("malformed room policy component")]
    InvalidPolicyComponent(#[source] components::ComponentError),
    /// The participant list does not list the creating user.
    #[error("the creator is not in the participant list")]
    CreatorNotListed,
    /// The `room_metadata` component does not decode.
    #[error("malformed room_metadata component")]
    InvalidRoomMetadata(#[source] components::ComponentError),
    /// The `room_metadata` component's `room_uri` is not the room's ID
    /// byte for byte (decision mimid-1wgh.351 as amended).
    #[error("the room_metadata room_uri is not the room's ID")]
    RoomUriNotRoomId,
    /// A parent-dependent room names a `parent_room` this hub does not
    /// host, which room-policy-04 §5 forbids: such a room "is always
    /// hosted on the same Hub as the parent room".
    #[error("the parent room {parent_id} is not hosted here")]
    ParentNotHosted {
        /// The `parent_room` the group named.
        parent_id: String,
    },
    /// A parent-dependent room's participants are not a subset of its
    /// parent's (room-policy-04 §5; decision mimid-1wgh.110).
    #[error("{outside} of the participants are not in the parent room")]
    NotInParent {
        /// How many of them the parent does not list.
        outside: usize,
    },
    /// A member's credential identity is not in the participant list
    /// (decision mimid-1wgh.6.1).
    #[error("the member at leaf {leaf_index} is not in the participant list")]
    MemberNotListed {
        /// The member's leaf index.
        leaf_index: u32,
    },
    /// A stored room could not be rebuilt, at startup or after a failed
    /// request.
    #[error("cannot rebuild room {room_id}")]
    Rebuild {
        /// The room.
        room_id: String,
        /// Why the stored GroupInfo, ratchet tree or a pending proposal
        /// failed.
        #[source]
        source: ObserverError,
    },
    /// A stored room rebuilt to another group or epoch than its snapshot
    /// records, or a replayed pending proposal has no ProposalRef.
    #[error("room {room_id} does not match its stored state")]
    SnapshotMismatch {
        /// The room.
        room_id: String,
    },
    /// Fresh hub secrets could not be generated: no system randomness.
    #[error("cannot generate the hub secrets")]
    KeyGeneration(#[source] mimi_mls::ErrorSource),
    /// The stored hub private key does not match the stored public key.
    #[error("the stored hub key pair is corrupt")]
    CorruptHubSecret,
    /// An in-memory MLS store could not be created.
    #[error("cannot create an MLS store")]
    MlsStore(#[source] mimi_mls::Error),
    /// A frank could not be computed or signed (protocol-07 §5.4.1.2).
    #[error("cannot frank the message")]
    Franking(#[source] mimi_protocol::Error),
    /// A groupInfo response could not be signed (protocol-07 §5.6).
    #[error("cannot sign the GroupInfo response")]
    GroupInfoResponse(#[source] mimi_protocol::Error),
    /// A room's GroupContext could not be read.
    #[error("cannot read the GroupContext")]
    GroupContext(#[source] mimi_mls::tls_codec::Error),
    /// A hub structure could not be TLS-encoded.
    #[error("cannot encode a hub structure")]
    Encode(#[source] mimi_mls::tls_codec::Error),
    /// An MLS structure could not be encoded or decoded.
    #[error("MLS state error")]
    Mls(#[source] ObserverError),
    /// The database failed.
    #[error("database error")]
    Store(#[from] StoreError),
    /// A request to a peer provider failed.
    #[error("peer provider request failed")]
    Peer(#[source] PeerError),
    /// The server of keyMaterial for users of this provider failed.
    #[error("local keyMaterial failed")]
    LocalKeyMaterial(#[source] LocalKeyMaterialError),
    /// A peer provider's response does not decode.
    #[error("undecodable peer response")]
    InvalidPeerResponse(#[source] mimi_mls::tls_codec::Error),
    /// A field is longer than this hub accepts (bead mimid-1wgh.52.2).
    #[error("a field is over the size limit")]
    FieldTooLong(#[source] crate::limits::TooLong),
    /// A reported message's frank does not verify (protocol-07 §5.9).
    #[error("the frank of reported message {index} does not verify")]
    UnverifiedAbusiveMessage {
        /// The message's position in the report.
        index: usize,
    },
    /// Room policy does not let the reporter report abuse: its role lacks
    /// room-policy-04 §8.3 `canReportAbuse`, it is banned, or its domain is
    /// not the `From` domain (decision mimid-1wgh.57).
    #[error("the reporter may not report abuse in this room")]
    ReportNotAllowed,
    /// A fanout this hub stored does not decode, so it cannot be served
    /// (`room_fanout`). This hub's own corruption and not the
    /// requester's fault, so it is an internal error rather than a
    /// refusal.
    #[error("a stored fanout does not decode")]
    CatchUpCorrupt(#[source] mimi_protocol::tls_codec::Error),
}

impl HubError {
    /// Whether [`Hub::create_room`] refused the group for what it is: its
    /// GroupInfo, extensions, policy components, parent or participants.
    ///
    /// The callers answer the request-level refusals themselves
    /// ([`HubError::InvalidRoomId`], [`HubError::ForeignRoom`],
    /// [`HubError::RoomExists`], [`HubError::GroupExists`] and
    /// [`HubError::OverQuota`]). Of the rest, `false` means a failure of
    /// the hub itself.
    ///
    /// The match is exhaustive on purpose: a new [`HubError`] variant must
    /// be classified here, so it cannot silently become a `serverFail` at
    /// the live stream's `CreateRoom` or the local listener (bead
    /// mimid-hehk.105).
    #[must_use]
    pub fn is_group_refusal(&self) -> bool {
        match self {
            Self::GroupInfoHasRatchetTree
            | Self::InvalidGroupInfo(_)
            | Self::UnsupportedCipherSuite { .. }
            | Self::WrongExternalSenders
            | Self::WrongExternalReceivers
            | Self::MissingExternalReceivers
            | Self::InvalidRequiredWireFormats(_)
            | Self::MissingFrankingAgent
            | Self::WrongFrankingAgent
            | Self::FrankAadNotRequired
            | Self::MissingBaseRoomPolicy
            | Self::InvalidBaseRoomPolicy(_)
            | Self::MissingParticipantList
            | Self::InvalidParticipantList(_)
            | Self::InvalidRolesList(_)
            | Self::InvalidPreauthList(_)
            | Self::InvalidPolicyComponent(_)
            | Self::CreatorNotListed
            | Self::MemberNotListed { .. }
            | Self::InvalidRoomMetadata(_)
            | Self::RoomUriNotRoomId
            | Self::ParentNotHosted { .. }
            | Self::NotInParent { .. }
            | Self::FieldTooLong(_) => true,
            Self::Busy { .. }
            | Self::NoSuchRoom
            | Self::NotListed
            | Self::NotExternalSender
            | Self::NotAbandoned
            | Self::OverQuota { .. }
            | Self::RoomClosed
            | Self::NotConfigured(_)
            | Self::AssetRefused(_)
            | Self::AssetFetch(_)
            | Self::AssetStatus(_)
            | Self::AssetTooLarge
            | Self::NoSuchAsset
            | Self::InvalidRequest(_)
            | Self::InvalidRoomId
            | Self::ForeignRoom
            | Self::RoomExists
            | Self::GroupExists
            | Self::GroupInfoTooLarge { .. }
            | Self::WrongGroup
            | Self::WrongEpoch { .. }
            | Self::Unseal(_)
            | Self::Rebuild { .. }
            | Self::SnapshotMismatch { .. }
            | Self::KeyGeneration(_)
            | Self::CorruptHubSecret
            | Self::MlsStore(_)
            | Self::Franking(_)
            | Self::GroupInfoResponse(_)
            | Self::GroupContext(_)
            | Self::Encode(_)
            | Self::Mls(_)
            | Self::Store(_)
            | Self::Peer(_)
            | Self::LocalKeyMaterial(_)
            | Self::InvalidPeerResponse(_)
            | Self::UnverifiedAbusiveMessage { .. }
            | Self::ReportNotAllowed
            | Self::CatchUpCorrupt(_) => false,
        }
    }
}
