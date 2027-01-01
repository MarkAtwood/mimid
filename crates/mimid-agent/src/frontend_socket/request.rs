//! What each request of a front end maps to (docs/design/
//! agent-frontend-protocol.md §4.3, §4.4; decision mimid-1wgh.276), run
//! after the connection's hello has passed (`connection`):
//!
//! | Request | Mapped to |
//! |---|---|
//! | `Load` | `projection::records` over [`Store::state`], read after [`Store::last_seq`]: `Records` frames, then `Loaded` with that number |
//! | `Subscribe` | [`Store::resume`] with the hello's boot, then [`Store::changes_since`] at each tick of [`Store::subscribe`], each change through `projection::change` |
//! | `History` | [`Store::history`], its messages projected, each too large for a frame as its stub, cut to fit a frame |
//! | `AttachmentLink` | [`Store::attachment_link`] |
//! | `BlobPut`, `BlobGet`, `BlobInfo` | `StoreApi::blob_put`, `blob_get`, `blob_info` |
//! | `Service` | `service::run_for_socket`, then [`Store::save`] |
//! | `Login` | [`Logins::check_plain`](mimid_agent_store::credentials::Logins::check_plain), the limiter per `source` and name |
//! | `ScramStart`, `ScramFinish` | [`Logins::scram_start`](mimid_agent_store::credentials::Logins::scram_start), [`Logins::scram_finish`](mimid_agent_store::credentials::Logins::scram_finish) |
//! | `CredentialActive` (version 2) | [`Credentials::is_active`], for a credential of the user's or the agent token; one active joins those the connection was told of |
//! | `Ping` | the agent's lock taken and let go (decision mimid-1wgh.132) |
//! | `RecordCounts` | [`Store::record_counts`] |
//! | `CreateRoom` | [`Store::create_room_with`], its access absent as false, then [`Store::save`] |
//! | every other Store action | the `Store` method of the same name, then [`Store::save`] |
//!
//! A request naming a room no front end is shown (the user's self room),
//! or a record of one, is answered `notFound` as an unknown key is.
//!
//! A `BlobPut` that starts an upload may declare its total `size`. The
//! upload's idle deadline is then [`flow::SCRAM_SESSION_LIFETIME`] plus
//! that size at [`UPLOAD_FLOOR_RATE`], or the same for
//! [`crate::MAX_SIZE_UPLOAD`] when it declares none. The connection's
//! request loop drops an upload at that deadline, and each non-empty
//! chunk moves it (bead mimid-hehk.288).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use mimid_agent_core::AgentError;
use mimid_agent_core::with_causes;
use mimid_agent_store::action::{
    ActionError, MemberChanges, Outcome as StoreOutcome, OutgoingFile as StoreFile,
    Role as StoreRole, RoomAccess, SendOptions, Topic as StoreTopic,
};
use mimid_agent_store::api::{BlobAccessError, StoreApi};
use mimid_agent_store::catalogue::CatalogueRecord;
use mimid_agent_store::credentials::scram::{ScramError, ServerFirst};
use mimid_agent_store::credentials::{CredentialId, Credentials, Login};
use mimid_agent_store::projection::{self, HiddenRooms, Kind, Projected, WireRecord};
use mimid_agent_store::record::{Message as StoreMessage, MessageExpiry as StoreExpiry};
use mimid_agent_store::{
    Boot, Change as StoreChange, Direction as StoreDirection, Point, State, Store,
};
use mimid_frontend::cbor::{self, Value};
use mimid_frontend::result::{
    ActionResult, AnswerResult, BlobChunk, BlobInfo, BlobUpload, ConsentRequest, Credential,
    HistoryEntry, HistoryPage, Link, Outcome, RecordCounts, ScramChallenge, ScramFinal,
    ServiceReply,
};
use mimid_frontend::{
    AgentMessage, Answer, BLOB_CHUNK_LEN, BodyType, Change, Changed, Direction, ErrorCode,
    ErrorMessage, Loaded, MAX_FRAME_LEN, MAX_KEY_LEN, Op, Payload, Record, RecordEntry,
    RecordImage, RecordStub, RecordType, Records, Role, SignalKind, TooOld, Topic, flow,
};
use mimid_telemetry::refusals::Refusal;
use tokio::sync::{Notify, broadcast, mpsc, watch};
use tokio::time::Instant as TokioInstant;

use super::{OutMessage, Shared, out_message};
use crate::http::stopped;

/// Octets of a frame that are not its records or messages: the frame's
/// own map, `t`, `id` and the array's head, with room to spare. INVENTED,
/// NOT FROM SPEC.
const FRAME_OVERHEAD: usize = 256;

/// Octets of a `Records` entry besides its image: the entry's map, `type`
/// and its value, the `record` key.
const ENTRY_OVERHEAD: usize = 32;

/// Octets of a `Records` entry that is a stub, besides its key and room:
/// the map, `type` and the longest type name, the `key` and `room` heads,
/// `tooLarge` and `size` with the largest integer, with room to spare.
const STUB_OVERHEAD: usize = 64;

/// The most octets of records or messages one frame carries.
const FRAME_BUDGET: usize = MAX_FRAME_LEN - FRAME_OVERHEAD;

/// A request refused: its `Error`'s code, text, and for a store action
/// refused by room policy or by the hub, what says so (decision
/// mimid-1wgh.348).
#[derive(Debug)]
pub(super) struct Refused {
    code: ErrorCode,
    text: Option<String>,
    capability: Option<String>,
    hub: bool,
}

fn refused(code: ErrorCode, text: impl Into<String>) -> Refused {
    Refused {
        code,
        text: Some(text.into()),
        capability: None,
        hub: false,
    }
}

/// What a request comes to: its `Answer`'s result, or its refusal.
type Reply = Result<Option<Payload>, Refused>;

/// An `ActionResult` as the answer's result.
fn action(result: ActionResult) -> Reply {
    Ok(Some(result.to_payload()))
}

fn outcome(outcome: StoreOutcome) -> Outcome {
    match outcome {
        StoreOutcome::Queued => Outcome::Queued,
        StoreOutcome::ConsentRequested { .. } | StoreOutcome::ConsentRequestedBatch { .. } => {
            Outcome::ConsentRequested
        }
        _ => Outcome::Accepted,
    }
}

/// The `value` of a consent-request outcome: one `{user, room,
/// alreadyPending}` map, or `pendingConsents` for a batch (decision
/// mimid-1wgh.369).
fn consent_value(outcome: &StoreOutcome) -> Result<Option<Payload>, Refused> {
    let request = |user: &str, room: &str, already_pending: bool| {
        ConsentRequest {
            user: user.to_owned(),
            room: room.to_owned(),
            already_pending,
        }
        .to_value()
    };
    match outcome {
        StoreOutcome::ConsentRequested {
            user,
            room,
            already_pending,
        } => payload(request(user, room, *already_pending)),
        StoreOutcome::ConsentRequestedBatch { pending } => payload(map(vec![(
            "pendingConsents",
            Value::Array(
                pending
                    .iter()
                    .map(|pending| request(&pending.user, &pending.room, pending.already_pending))
                    .collect(),
            ),
        )])),
        _ => Ok(None),
    }
}

/// An `ActionResult` for a Store outcome, including its consent-request
/// value (decision mimid-1wgh.369). A `consentRequested` outcome is a
/// version 3 member of the closed `outcome` set, so a connection that
/// negotiated an older version is refused rather than sent it.
fn action_result(version: u64, store_outcome: StoreOutcome) -> Result<ActionResult, Refused> {
    if version < 3
        && matches!(
            store_outcome,
            StoreOutcome::ConsentRequested { .. } | StoreOutcome::ConsentRequestedBatch { .. }
        )
    {
        return Err(refused(
            ErrorCode::NotAllowed,
            "consentRequested needs front-end protocol version 3",
        ));
    }
    let value = consent_value(&store_outcome)?;
    Ok(ActionResult {
        outcome: Some(outcome(store_outcome)),
        value,
        ..ActionResult::default()
    })
}

/// The code and text of a store action's error (decision
/// mimid-1wgh.276).
fn action_refused(error: &ActionError) -> Refused {
    use ActionError as E;
    let code = match error {
        E::NoSuchRoom(_)
        | E::NoSuchMessage(_)
        | E::NoSuchReaction(_)
        | E::NoSuchClient(_)
        | E::NoSuchBlob(_)
        | E::Agent(AgentError::NoSuchRoom(_) | AgentError::NoSuchInvite(_)) => ErrorCode::NotFound,
        E::Agent(AgentError::NotPermitted { .. }) | E::FixedMembership => ErrorCode::NotAllowed,
        E::OwnRole | E::OwnIdentity => ErrorCode::Forbidden,
        E::Agent(AgentError::Refused { .. } | AgentError::Method { .. })
        | E::LookupRefused { .. } => ErrorCode::Refused,
        E::Agent(
            AgentError::NotReached { .. }
            | AgentError::Stream { .. }
            | AgentError::StreamOff { .. }
            | AgentError::CannotStartOffline { .. },
        ) => ErrorCode::ServerUnavailable,
        E::Agent(AgentError::Invalid(_))
        | E::NotEditable(_)
        | E::NotReferable(_)
        | E::NotDirect
        | E::NoSuchRole { .. }
        | E::TooManyVersions
        | E::NotReportable(_)
        | E::NotOneRoom
        | E::InvalidCall(_)
        | E::Expiry(_)
        | E::NotARoomUri(_) => ErrorCode::InvalidArguments,
        // Decision mimid-1wgh.345 item 6: refused for the reason the text
        // gives, which a look-up with `again`, or a forgotten room, may
        // change.
        E::NotCatalogued(_) | E::ClosedWhenLookedUp(_) => ErrorCode::Forbidden,
        _ => ErrorCode::ServerFail,
    };
    // Decision mimid-1wgh.348: the capability a role lacks, and the
    // hub's own refusal, so that a front end out of process tells them
    // from FixedMembership and from the server's other errors.
    let (capability, hub) = match error {
        E::Agent(AgentError::NotPermitted { capability, .. }) => {
            (Some((*capability).to_owned()), false)
        }
        E::Agent(AgentError::Refused { .. }) => (None, true),
        _ => (None, false),
    };
    Refused {
        capability,
        hub,
        ..refused(code, with_causes(&error))
    }
}

/// How fast an open upload is allowed to make progress, in octets per
/// second: its idle time is [`flow::SCRAM_SESSION_LIFETIME`] plus its
/// declared size at this rate. An upload that declares no size gets the
/// time for the largest blob. INVENTED, NOT FROM SPEC (bead
/// mimid-hehk.288).
pub(super) const UPLOAD_FLOOR_RATE: u64 = 64 * 1024;

/// An open upload's idle bound: time for its declared size at
/// [`UPLOAD_FLOOR_RATE`], on top of the time a SCRAM exchange has.
pub(super) fn upload_idle_lifetime(declared: Option<u64>) -> Duration {
    let most = u64::try_from(crate::MAX_SIZE_UPLOAD).unwrap_or(u64::MAX);
    let size = declared.unwrap_or(most).min(most);
    flow::SCRAM_SESSION_LIFETIME + Duration::from_secs(size.div_ceil(UPLOAD_FLOOR_RATE))
}

/// One open upload: its bytes, and when it expires if no more arrive.
#[derive(Debug)]
struct OpenUpload {
    content: Vec<u8>,
    idle: Duration,
    expires_at: TokioInstant,
}

impl OpenUpload {
    fn new(declared: Option<u64>, now: TokioInstant) -> Self {
        let idle = upload_idle_lifetime(declared);
        Self {
            content: Vec::new(),
            idle,
            expires_at: now + idle,
        }
    }

    /// A non-empty chunk arrived: the upload is not idle.
    fn touch(&mut self, now: TokioInstant) {
        self.expires_at = now + self.idle;
    }
}

/// The blob uploads open on one connection (`BlobPut` not `last`).
#[derive(Debug, Default)]
struct Uploads {
    open: HashMap<u64, OpenUpload>,
    next: u64,
}

impl Uploads {
    /// Starts upload `number`, its idle bound from `declared` (or the
    /// largest blob when there is none).
    fn insert(&mut self, number: u64, declared: Option<u64>, now: TokioInstant) {
        self.open.insert(number, OpenUpload::new(declared, now));
    }

    /// Drops uploads idle at `now`; returns how many and how many octets
    /// of their content they held.
    fn expire(&mut self, now: TokioInstant) -> (usize, usize) {
        let mut uploads = 0;
        let mut octets = 0;
        self.open.retain(|_, upload| {
            let live = upload.expires_at > now;
            if !live {
                uploads += 1;
                octets += upload.content.len();
            }
            live
        });
        (uploads, octets)
    }

    /// The upload `number` if it is still live at `now`, removing it if
    /// its idle deadline has passed.
    fn live_mut(&mut self, number: u64, now: TokioInstant) -> Option<&mut OpenUpload> {
        if self
            .open
            .get(&number)
            .is_some_and(|upload| upload.expires_at <= now)
        {
            self.open.remove(&number);
            return None;
        }
        self.open.get_mut(&number)
    }

    /// When the first upload expires, if any is open.
    fn next_expiry(&self) -> Option<TokioInstant> {
        self.open.values().map(|upload| upload.expires_at).min()
    }
}

/// A SCRAM exchange between `ScramStart` and `ScramFinish`.
struct ScramSession {
    first: ServerFirst,
    source: IpAddr,
    started: Instant,
}

#[derive(Default)]
struct ScramSessions {
    open: HashMap<u64, ScramSession>,
    next: u64,
}

impl ScramSessions {
    /// Drops exchanges whose [`flow::SCRAM_SESSION_LIFETIME`] has passed
    /// at `now`.
    fn retain_live(&mut self, now: Instant) {
        self.open.retain(|_, session| {
            now.duration_since(session.started) < flow::SCRAM_SESSION_LIFETIME
        });
    }

    /// Takes exchange `session` if it is still live at `now`.
    fn take_live(&mut self, session: u64, now: Instant) -> Option<ScramSession> {
        self.open
            .remove(&session)
            .filter(|session| now.duration_since(session.started) < flow::SCRAM_SESSION_LIFETIME)
    }
}

/// What a connection's requests share once its hello has passed.
pub(super) struct Ctx {
    pub(super) shared: Arc<Shared>,
    /// The store of the one user the agent ran when the hello was
    /// answered: the connection's for its life.
    pub(super) store: Arc<Store>,
    /// That user's credentials.
    pub(super) credentials: Arc<Credentials>,
    pub(super) tx: mpsc::Sender<OutMessage>,
    /// The credential the hello presented.
    pub(super) login: Login,
    pub(super) front_end: String,
    pub(super) instance: String,
    /// The connection's own source for the limiter, which a `Login` or
    /// `ScramStart` with no `source` is counted against (decisions
    /// mimid-1wgh.274, mimid-1wgh.334 item 3).
    pub(super) source: IpAddr,
    /// The version the hello said, which the connection speaks: a
    /// request of a later one is refused (decision mimid-1wgh.382).
    pub(super) version: u64,
    /// The store's boot when the hello was answered.
    boot: Boot,
    /// Raised when the connection's request loop has ended, so an action
    /// running on past it does not wait to write to a front end that is
    /// gone.
    closed: watch::Receiver<bool>,
    /// The daemon's stop, and the user's connection place closing: a send
    /// of a control frame or of a request's answer waits for a place in
    /// the writer's queue, and must not outlast either (bead
    /// mimid-hehk.108).
    stop: watch::Receiver<bool>,
    user_stopped: watch::Receiver<bool>,
    /// The ids of the requests not yet answered.
    pub(super) outstanding: Mutex<HashSet<u64>>,
    /// The credentials this connection was told of: the hello's, those
    /// `Login` and `ScramFinish` answered, and those `CredentialActive`
    /// answered active. Bounded by the user's active credentials, since
    /// a revoked one leaves it (`check_revocations`).
    seen: Mutex<BTreeSet<CredentialId>>,
    /// Whether a `Subscribe` is live.
    pub(super) subscribed: AtomicBool,
    uploads: Mutex<Uploads>,
    /// Wakes the connection's request loop when an upload is opened,
    /// progresses, finishes or is discarded, so it can arm the next
    /// expiry.
    uploads_changed: Notify,
    /// Wakes a test waiting for the connection's timer to expire an
    /// upload.
    #[cfg(test)]
    uploads_expired: Notify,
    scram: Mutex<ScramSessions>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Ctx {
    #[allow(
        clippy::too_many_arguments,
        reason = "what the hello settled, each its own field"
    )]
    pub(super) fn new(
        shared: Arc<Shared>,
        (store, credentials): (Arc<Store>, Arc<Credentials>),
        tx: mpsc::Sender<OutMessage>,
        login: Login,
        front_end: String,
        instance: String,
        source: IpAddr,
        version: u64,
        closed: watch::Receiver<bool>,
        stop: watch::Receiver<bool>,
        user_stopped: watch::Receiver<bool>,
    ) -> Self {
        let boot = store.boot();
        let seen = BTreeSet::from([login.id]);
        Self {
            shared,
            store,
            credentials,
            tx,
            login,
            front_end,
            instance,
            source,
            version,
            boot,
            closed,
            stop,
            user_stopped,
            outstanding: Mutex::default(),
            seen: Mutex::new(seen),
            subscribed: AtomicBool::new(false),
            uploads: Mutex::default(),
            uploads_changed: Notify::new(),
            #[cfg(test)]
            uploads_expired: Notify::new(),
            scram: Mutex::default(),
        }
    }

    /// The first open upload's idle deadline, if one is open.
    pub(super) fn next_upload_expiry(&self) -> Option<TokioInstant> {
        lock(&self.uploads).next_expiry()
    }

    /// Drops every upload that has been idle past its computed deadline.
    /// Returns how many and how many octets of content they held.
    pub(super) fn expire_uploads(&self) -> (usize, usize) {
        let (uploads, octets) = lock(&self.uploads).expire(TokioInstant::now());
        if uploads > 0 {
            tracing::debug!(
                uploads,
                octets,
                "open front-end blob uploads expired while idle"
            );
            #[cfg(test)]
            self.uploads_expired.notify_one();
        }
        (uploads, octets)
    }

    /// Drops every upload still open. The connection is over, so what
    /// they held is no longer needed, even if a store action outlives
    /// it and keeps this `Ctx` alive.
    pub(super) fn clear_uploads(&self) {
        lock(&self.uploads).open.clear();
    }

    /// A change to the open uploads, for the connection's timer.
    pub(super) fn uploads_changed(&self) -> &Notify {
        &self.uploads_changed
    }

    /// How many uploads are open and how many octets of content they
    /// hold, for a test.
    #[cfg(test)]
    pub(super) fn open_uploads(&self) -> (usize, usize) {
        let uploads = lock(&self.uploads);
        (
            uploads.open.len(),
            uploads
                .open
                .values()
                .map(|upload| upload.content.len())
                .sum(),
        )
    }

    /// Raised when the connection's timer expires an upload, for a test.
    #[cfg(test)]
    pub(super) fn uploads_expired(&self) -> &Notify {
        &self.uploads_expired
    }

    pub(super) async fn send(&self, message: AgentMessage) {
        // A closed channel means the writer is gone with the connection.
        // So does the connection's own end, which a store action running
        // on past it must not wait for (bead mimid-hehk.241). The daemon's
        // stop and the user's connection place closing are ends too: a
        // front end that does not read fills the writer's queue, and a
        // send waiting for a place in it must not keep the serve loop
        // from reaching its cleanup (bead mimid-hehk.108).
        #[cfg(feature = "test-flow")]
        let _sending = super::testing::Sending::new();
        let mut closed = self.closed.clone();
        let mut stop = self.stop.clone();
        let mut user_stopped = self.user_stopped.clone();
        tokio::select! {
            biased;
            _ = closed.wait_for(|closed| *closed) => {}
            _ = stopped(&mut stop) => {}
            _ = stopped(&mut user_stopped) => {}
            _ = self.tx.send(out_message(message)) => {}
        }
    }

    /// Ends request `id` with `reply`: it stops being outstanding before
    /// its answer leaves, so a front end that reads the answer may send
    /// another request at once.
    async fn finish(&self, id: u64, reply: Reply) {
        lock(&self.outstanding).remove(&id);
        #[cfg(feature = "test-flow")]
        super::testing::request_finished();
        let message = match reply {
            Ok(result) => AgentMessage::Answer(Answer {
                id,
                result,
                extra: Vec::new(),
            }),
            Err(Refused {
                code,
                text,
                capability,
                hub,
            }) => {
                // A `serverFail` is the agent's own failure, not the
                // caller's: without this only the front end, another
                // process, knows that this agent's database is failing.
                // One line per window, because a front end that retries
                // decides how many (bead mimid-hehk.224).
                if code == ErrorCode::ServerFail
                    && let Some(suppressed) = Refusal::FrontendRequestFailed.count()
                {
                    tracing::error!(
                        name: "frontend_request_failed",
                        request = id,
                        reason = text.as_deref().unwrap_or("no reason given"),
                        suppressed,
                        "a front end's request could not be served"
                    );
                }
                AgentMessage::Error(ErrorMessage {
                    text,
                    capability,
                    hub,
                    ..ErrorMessage::new(Some(id), code)
                })
            }
        };
        self.send(message).await;
    }

    /// Answers request `id`, whose task ended abnormally, with
    /// `serverFail`, and takes it out of outstanding, so its place is
    /// free. A request that answered already (a `Subscribe` pushing
    /// changes) is left alone, as is its connection.
    pub(super) async fn request_failed(&self, id: u64) {
        if !lock(&self.outstanding).remove(&id) {
            return;
        }
        self.finish(
            id,
            Err(refused(
                ErrorCode::ServerFail,
                "the request's task ended abnormally",
            )),
        )
        .await;
    }

    /// Sends `CredentialRevoked` for each credential this connection was
    /// told of that is no longer active; `false` if the hello's own is
    /// one, and the connection is to close (decision mimid-1wgh.274).
    pub(super) async fn check_revocations(&self) -> bool {
        let revoked: Vec<CredentialId> = {
            let mut seen = lock(&self.seen);
            let gone: Vec<CredentialId> = seen
                .iter()
                .copied()
                .filter(|id| !self.credentials.is_active(*id))
                .collect();
            for id in &gone {
                seen.remove(id);
            }
            gone
        };
        for id in &revoked {
            self.send(AgentMessage::CredentialRevoked(
                mimid_frontend::CredentialRevoked {
                    credential: id.0,
                    extra: Vec::new(),
                },
            ))
            .await;
        }
        !revoked.contains(&self.login.id)
    }

    /// Whether `login` may be used through this socket: a login of the
    /// store's user (docs/design/multi-user-agent.md §3), as the agent's
    /// own front ends hold theirs.
    fn bound(&self, login: &Login) -> bool {
        login.tenant() == Some(self.store.tenant())
    }

    /// Notes a login of a front end's user by `mechanism` from `source`,
    /// and logs it (docs/design/frontend-auth.md §7.2): at INFO, except
    /// from a loopback source, where only the credential's first login
    /// this run is INFO and later ones DEBUG
    /// ([`mimid_agent_store::credentials::Logins::first_use`]).
    fn note_login(&self, login: &Login, mechanism: &'static str, source: IpAddr) {
        lock(&self.seen).insert(login.id);
        self.credentials.limiter().succeeded(source);
        self.credentials.note_used(
            login.id,
            &format!("{} {} {source}", self.front_end, self.instance),
        );
        let first = self.credentials.logins().first_use(login.id);
        if source.is_loopback() && !first {
            tracing::debug!(
                front_end = %self.front_end,
                instance = %self.instance,
                remote = %source,
                mechanism,
                credential = %login.name,
                "front-end user login checked at the agent"
            );
        } else {
            tracing::info!(
                name: "agent_login",
                front_end = %self.front_end,
                instance = %self.instance,
                remote = %source,
                mechanism,
                credential = %login.name,
                "front-end user login checked at the agent"
            );
        }
    }

    /// Counts a failed login of a front end's user from `source` and
    /// waits the source's delay (docs/design/frontend-auth.md §7.1).
    /// `reason` is `no-such-credential` for a credential that does not
    /// match, and `check-failed` when the check itself could not be made
    /// (bead mimid-hehk.193).
    async fn login_failed(
        &self,
        source: IpAddr,
        mechanism: &'static str,
        reason: &'static str,
        name: Option<&str>,
    ) {
        let failure = self.credentials.limiter().failed(source, name);
        if failure.slowing_starts {
            tracing::warn!(
                name: "agent_login_slowed",
                front_end = %self.front_end,
                remote = %source,
                failures = failure.failures,
                "failed logins from this source are now answered slowly"
            );
        }
        if failure.first {
            tracing::info!(
                name: "agent_login_failed",
                front_end = %self.front_end,
                remote = %source,
                mechanism,
                reason,
                "login through the front-end socket failed"
            );
        } else {
            tracing::debug!(
                front_end = %self.front_end,
                remote = %source,
                mechanism,
                reason,
                "login through the front-end socket failed"
            );
        }
        if !failure.delay.is_zero() {
            tokio::time::sleep(failure.delay).await;
        }
    }
}

/// Runs request `id`, `op`, to its last frame.
pub(super) async fn run(ctx: &Ctx, id: u64, op: Op) {
    // Tests only: a request that panics, so the connection's answer and
    // logging of a panicked request task can be driven (bead
    // mimid-hehk.140). Never compiled into a build that ships.
    #[cfg(feature = "test-panics")]
    if matches!(&op, Op::Service { text } if text == "mimid-test-only: panic") {
        panic!("a test-only request panicked");
    }
    match op {
        Op::Load => load(ctx, id).await,
        Op::Subscribe { from } => subscribe(ctx, id, from).await,
        op => {
            let is_action = is_store_action(&op);
            let reply = answer(ctx, op).await;
            if is_action && let Err(error) = ctx.store.save().await {
                tracing::warn!(
                    name: "frontend_save_failed",
                    error = &error as &dyn std::error::Error,
                    "the store could not be saved after a front end's action"
                );
            }
            ctx.finish(id, reply).await;
        }
    }
}

/// Whether `op` is one of the user's actions on the store, or may run
/// one: a `Service` command such as `forget-room` or `create` changes the
/// store too, and its changes go out with the save that follows, not
/// with the next sync's.
pub(super) fn is_store_action(op: &Op) -> bool {
    !matches!(
        op,
        Op::Load
            | Op::Subscribe { .. }
            | Op::History { .. }
            | Op::AttachmentLink { .. }
            | Op::BlobPut { .. }
            | Op::BlobGet { .. }
            | Op::BlobInfo { .. }
            | Op::Login { .. }
            | Op::ScramStart { .. }
            | Op::ScramFinish { .. }
            | Op::Ping
            | Op::RecordCounts
            | Op::CredentialActive { .. }
    )
}

// ---- Records as CBOR (decision mimid-1wgh.261) ----

/// `value`, a record's JSON form, as CBOR: numbers as integers. `None`
/// for a float, which no image holds.
fn cbor_of(value: &serde_json::Value) -> Option<Value> {
    Some(match value {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => match (n.as_u64(), n.as_i64()) {
            (Some(u), _) => Value::Uint(u),
            // Major type 1 holds -1 - n.
            (None, Some(i)) if i < 0 => Value::Nint(u64::try_from(!i).ok()?),
            _ => return None,
        },
        serde_json::Value::String(s) => Value::Text(s.clone()),
        serde_json::Value::Array(items) => {
            Value::Array(items.iter().map(cbor_of).collect::<Option<_>>()?)
        }
        serde_json::Value::Object(members) => Value::Map(
            members
                .iter()
                .map(|(k, v)| Some((Value::Text(k.clone()), cbor_of(v)?)))
                .collect::<Option<_>>()?,
        ),
    })
}

/// The image of JSON form `value` if it fits in a frame, or else the
/// octets it takes: its image's, encoded, or for a record that has no
/// image (a float; decision mimid-1wgh.261) its JSON form's.
fn fitted(value: &serde_json::Value) -> Result<RecordImage, usize> {
    match cbor_of(value).and_then(|v| RecordImage::new(v).ok()) {
        Some(image) => {
            let len = cbor::encode(image.value()).len();
            if len + ENTRY_OVERHEAD <= FRAME_BUDGET {
                Ok(image)
            } else {
                Err(len)
            }
        }
        None => Err(serde_json::to_vec(value).map_or(usize::MAX, |json| json.len())),
    }
}

/// The image of JSON form `value`, if it is one that fits in a frame:
/// for an answer's record, which holds images only; its `Changed`
/// carries the stub (decision mimid-1wgh.346 item 3).
///
/// One window for the event, not one per record: a record's key may be
/// a peer's URI, so a window per record would need a bounded map of
/// peer-chosen keys, and one noisy record would still hide another's.
/// The line that is written names the record and its key, and
/// `mimid.refusals` counts every one (bead mimid-hehk.199).
fn image_of_json(value: &serde_json::Value, what: &str, key: &str) -> Option<RecordImage> {
    match fitted(value) {
        Ok(image) => Some(image),
        Err(size) => {
            if let Some(suppressed) = Refusal::FrontendRecordTooLarge.count() {
                tracing::warn!(
                    name: "frontend_record_too_large",
                    record = what,
                    key,
                    size,
                    suppressed,
                    "a record is left out of an answer of the front-end socket: it is no image or does not fit in a frame"
                );
            }
            None
        }
    }
}

/// The stub of record `key`, JSON form `value`, whose image takes `size`
/// octets, too many for a frame: its type, key, size and room (decision
/// mimid-1wgh.330). `None` if its key is too long for a stub, and then
/// it is left out (decision mimid-1wgh.345 item 4). Logged either way.
fn stub_of(
    record_type: RecordType,
    what: &str,
    key: &str,
    value: &serde_json::Value,
    size: usize,
) -> Option<RecordStub> {
    if key.len() > MAX_KEY_LEN {
        // A catalogue room's key is its URI, which may be longer than a
        // stub's key; its bounded rows make this unreachable in practice
        // (decision mimid-1wgh.345 item 4).
        if let Some(suppressed) = Refusal::FrontendRecordTooLarge.count() {
            tracing::warn!(
                name: "frontend_record_too_large",
                record = what,
                key,
                size,
                suppressed,
                "a record does not fit in a frame of the front-end socket and its key does not fit in a stub: it is left out"
            );
        }
        return None;
    }
    if let Some(suppressed) = Refusal::FrontendRecordTooLarge.count() {
        tracing::warn!(
            name: "frontend_record_too_large",
            record = what,
            key,
            size,
            suppressed,
            "a record does not fit in a frame of the front-end socket and is sent as its stub"
        );
    }
    let room = value
        .get("room")
        .and_then(serde_json::Value::as_str)
        .filter(|room| (1..=MAX_KEY_LEN).contains(&room.len()))
        .map(str::to_owned);
    Some(RecordStub {
        record_type,
        key: key.to_owned(),
        size: size as u64,
        room,
        extra: Vec::new(),
    })
}

/// What the socket sends of a record in `Load` and in `Changed`: its
/// image, or its stub if the image does not fit in a frame, never
/// nothing (decision mimid-1wgh.275 item 4, as Mark changed it on
/// 2026-12-04; decision mimid-1wgh.330). `None` for a kind of record this
/// protocol has no type for, and for one too large whose key is too long
/// for a stub (decision mimid-1wgh.345 item 4).
fn wire_entry(record: &WireRecord) -> Option<RecordEntry> {
    let record_type = record_type(record.kind)?;
    Some(match fitted(&record.value) {
        Ok(image) => RecordEntry::Record(Record {
            record_type,
            record: image,
            extra: Vec::new(),
        }),
        Err(size) => RecordEntry::Stub(stub_of(
            record_type,
            record.kind.as_str(),
            &record.key,
            &record.value,
            size,
        )?),
    })
}

/// What a `History` page holds of message `message`: its image, or its
/// stub if the image does not fit in a frame (decision mimid-1wgh.346).
fn history_entry(message: &StoreMessage) -> Option<HistoryEntry> {
    let value = json_of(message)?;
    Some(match fitted(&value) {
        Ok(image) => HistoryEntry::Message(image),
        Err(size) => HistoryEntry::Stub(stub_of(
            RecordType::Message,
            Kind::Message.as_str(),
            &message.key,
            &value,
            size,
        )?),
    })
}

/// The octets of a stub in a frame, at most.
fn stub_len(stub: &RecordStub) -> usize {
    STUB_OVERHEAD + stub.key.len() + stub.room.as_ref().map_or(0, String::len)
}

/// The octets `entry` takes in a `Records` frame, at most.
fn entry_len(entry: &RecordEntry) -> usize {
    match entry {
        RecordEntry::Record(r) => cbor::encode(r.record.value()).len() + ENTRY_OVERHEAD,
        RecordEntry::Stub(s) => stub_len(s),
        _ => FRAME_BUDGET,
    }
}

/// The JSON form of a record the store returned, `ext` removed, as
/// `projection` makes it.
fn json_of<T: serde::Serialize>(record: &T) -> Option<serde_json::Value> {
    let mut value = serde_json::to_value(record).ok()?;
    if let Some(object) = value.as_object_mut() {
        object.remove("ext");
        object.remove("contactExt");
    }
    Some(value)
}

/// The image of a record the store returned, `ext` removed, if it fits
/// in a frame.
fn image_of<T: serde::Serialize>(record: &T, what: &str, key: &str) -> Option<RecordImage> {
    image_of_json(&json_of(record)?, what, key)
}

fn record_type(kind: Kind) -> Option<RecordType> {
    Some(match kind {
        Kind::Room => RecordType::Room,
        Kind::SystemChat => RecordType::SystemChat,
        Kind::Person => RecordType::Person,
        Kind::Client => RecordType::Client,
        Kind::Message => RecordType::Message,
        Kind::Ban => RecordType::Ban,
        Kind::ReadPosition => RecordType::ReadPosition,
        Kind::Invite => RecordType::Invite,
        Kind::Catalogue => RecordType::Catalogue,
        _ => return None,
    })
}

// ---- Load and Subscribe ----

/// `Load`: every record shown, in as many `Records` frames as they need,
/// then `Loaded` with the sequence number read before them, so a change
/// published since is sent again by `Subscribe`, never missed.
async fn load(ctx: &Ctx, id: u64) {
    let store = &ctx.store;
    let hidden = store.hidden_rooms().await;
    let seq = store.last_seq();
    let records: Vec<RecordEntry> = {
        let state = store.state();
        projection::records(&state, &hidden)
    }
    .iter()
    .filter_map(wire_entry)
    .collect();
    let mut batch = Vec::new();
    let mut size = 0;
    for record in records {
        let len = entry_len(&record);
        if size + len > FRAME_BUDGET && !batch.is_empty() {
            ctx.send(AgentMessage::Records(Records {
                id,
                records: std::mem::take(&mut batch),
                extra: Vec::new(),
            }))
            .await;
            size = 0;
        }
        size += len;
        batch.push(record);
    }
    if !batch.is_empty() {
        ctx.send(AgentMessage::Records(Records {
            id,
            records: batch,
            extra: Vec::new(),
        }))
        .await;
    }
    lock(&ctx.outstanding).remove(&id);
    ctx.send(AgentMessage::Loaded(Loaded {
        id,
        seq,
        extra: Vec::new(),
    }))
    .await;
}

/// `Subscribe` from `from`: `TooOld`, or an `Answer` and then a `Changed`
/// for every change after `from`, until the connection ends or the
/// subscriber falls behind the log (decision mimid-1wgh.275).
async fn subscribe(ctx: &Ctx, id: u64, from: u64) {
    if ctx.subscribed.swap(true, Ordering::SeqCst) {
        ctx.finish(
            id,
            Err(refused(
                ErrorCode::InvalidArguments,
                "this connection is subscribed already",
            )),
        )
        .await;
        return;
    }
    let store = &ctx.store;
    // Before reading the log, so nothing published in between is missed.
    let mut ticks = store.subscribe();
    let backlog = if from > store.last_seq() {
        None
    } else {
        store.resume(&ctx.boot, from).ok()
    };
    let Some(backlog) = backlog else {
        too_old(ctx, id).await;
        return;
    };
    let mut at = backlog.last().map_or(from, |(seq, _)| *seq);
    ctx.finish(id, Ok(None)).await;
    send_changes(ctx, backlog).await;
    loop {
        match ticks.recv().await {
            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => match store.changes_since(at) {
                Ok(changes) => {
                    if let Some((seq, _)) = changes.last() {
                        at = *seq;
                    }
                    send_changes(ctx, changes).await;
                }
                Err(_) => {
                    too_old(ctx, id).await;
                    return;
                }
            },
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}

async fn too_old(ctx: &Ctx, id: u64) {
    lock(&ctx.outstanding).remove(&id);
    ctx.subscribed.store(false, Ordering::SeqCst);
    ctx.send(AgentMessage::TooOld(TooOld {
        id,
        extra: Vec::new(),
    }))
    .await;
}

/// The protocol's change for the store's.
fn change_of(change: &StoreChange) -> Option<Change> {
    use StoreChange as S;
    Some(match change {
        S::PersonAdded(k) => Change::PersonAdded(k.clone()),
        S::PersonChanged(k) => Change::PersonChanged(k.clone()),
        S::PersonForgotten(k) => Change::PersonForgotten(k.clone()),
        S::ClientAdded(k) => Change::ClientAdded(k.clone()),
        S::ClientChanged(k) => Change::ClientChanged(k.clone()),
        S::ClientForgotten(k) => Change::ClientForgotten(k.clone()),
        S::RoomAdded(k) => Change::RoomAdded(k.clone()),
        S::RoomChanged(k) => Change::RoomChanged(k.clone()),
        S::RoomLeft(k) => Change::RoomLeft(k.clone()),
        S::RoomForgotten {
            key,
            messages,
            bans,
        } => Change::RoomForgotten {
            key: key.clone(),
            messages: messages.clone(),
            bans: bans.clone(),
        },
        S::SystemChatAdded(k) => Change::SystemChatAdded(k.clone()),
        S::SystemChatForgotten {
            key,
            contact,
            messages,
        } => Change::SystemChatForgotten {
            key: key.clone(),
            contact: contact.clone(),
            messages: messages.clone(),
        },
        S::CallSignal {
            room,
            sender,
            kind,
            sdp,
        } => Change::CallSignal {
            room: room.clone(),
            sender: sender.clone(),
            kind: match kind {
                mimid_agent_core::SignalKind::Offer => SignalKind::Offer,
                mimid_agent_core::SignalKind::Answer => SignalKind::Answer,
                mimid_agent_core::SignalKind::Candidate => SignalKind::Candidate,
                _ => return None,
            },
            sdp: sdp.clone(),
        },
        S::MessageAdded(k) => Change::MessageAdded(k.clone()),
        S::MessageChanged(k) => Change::MessageChanged(k.clone()),
        S::MessageDeleted(k) => Change::MessageDeleted(k.clone()),
        S::MessageExpired(k) => Change::MessageExpired(k.clone()),
        S::BanAdded(k) => Change::BanAdded(k.clone()),
        S::BanChanged(k) => Change::BanChanged(k.clone()),
        S::BanLifted(k) => Change::BanLifted(k.clone()),
        S::InvitePending(n) => Change::InvitePending(*n),
        S::InviteGone(n) => Change::InviteGone(*n),
        S::ReadPositionMoved(k) => Change::ReadPositionMoved(k.clone()),
        S::ReadPositionForgotten(k) => Change::ReadPositionForgotten(k.clone()),
        S::CatalogueChanged(uri) => Change::CatalogueChanged(uri.clone()),
        _ => return None,
    })
}

/// Sends `changes` as `Changed` frames, each with its record as it is
/// now, leaving out what is about a hidden room.
async fn send_changes(ctx: &Ctx, changes: Vec<(u64, StoreChange)>) {
    if changes.is_empty() {
        return;
    }
    let hidden = ctx.store.hidden_rooms().await;
    let frames: Vec<Changed> = {
        let state = ctx.store.state();
        changes
            .iter()
            .filter_map(|(seq, change)| changed(&state, &hidden, *seq, change))
            .collect()
    };
    for frame in frames {
        ctx.send(AgentMessage::Changed(frame)).await;
    }
}

fn changed(state: &State, hidden: &HiddenRooms, seq: u64, change: &StoreChange) -> Option<Changed> {
    let (record, stub) = match projection::change(state, change, hidden) {
        Projected::Hidden => return None,
        Projected::Record(record) => match wire_entry(&record)? {
            RecordEntry::Record(r) => (Some(r.record), None),
            RecordEntry::Stub(s) => (None, Some(s)),
            _ => return None,
        },
        _ => (None, None),
    };
    Some(Changed {
        seq,
        change: change_of(change)?,
        record,
        stub,
        extra: Vec::new(),
    })
}

// ---- The self room ----

/// Whether `op` names a hidden room, or a message, ban, read position or
/// invite of one (decision mimid-1wgh.276).
async fn names_hidden(ctx: &Ctx, op: &Op) -> bool {
    let mut rooms: Vec<&str> = Vec::new();
    let mut messages: Vec<&str> = Vec::new();
    let mut bans: Vec<&str> = Vec::new();
    let mut positions: Vec<&str> = Vec::new();
    let mut invites: Vec<u64> = Vec::new();
    match op {
        Op::History { room, message, .. } => {
            rooms.push(room);
            messages.extend(message.as_deref());
        }
        Op::AttachmentLink { message, .. }
        | Op::Edit { message, .. }
        | Op::Retract { message }
        | Op::React { message, .. }
        | Op::Unreact { message, .. }
        | Op::DeleteMessage { message }
        | Op::MarkRead { message, .. } => messages.push(message),
        Op::ChangeMembers { room, .. }
        | Op::SetSubject { room, .. }
        | Op::Leave { room }
        | Op::ForgetRoom { room }
        | Op::HideRoom { room }
        | Op::Ban { room, .. }
        | Op::Kick { room, .. }
        | Op::SetMessageExpiry { room, .. }
        | Op::SetRoomAccess { room, .. }
        | Op::SendCallSignal { room, .. } => rooms.push(room),
        Op::LookupRoom { uri, .. }
        | Op::JoinCatalogueRoom { uri }
        | Op::ForgetCatalogueRoom { uri } => {
            // A room named by its URI (decision mimid-1wgh.345 item 6).
            return ctx.store.hidden_rooms().await.has_catalogue(uri);
        }
        Op::Send {
            room, in_reply_to, ..
        } => {
            rooms.push(room);
            messages.extend(in_reply_to.as_deref());
        }
        Op::StartCall { parent, .. } => rooms.push(parent),
        Op::SetReadPosition {
            key, room, message, ..
        } => {
            positions.push(key);
            rooms.push(room);
            messages.extend(message.as_deref());
        }
        Op::SetBanTerms { ban, .. } | Op::Unban { ban } => bans.push(ban),
        Op::ForgetReadPosition { key } => positions.push(key),
        Op::Report { messages: keys, .. } => messages.extend(keys.iter().map(String::as_str)),
        Op::AcceptInvite { number } | Op::DeclineInvite { number } => invites.push(*number),
        _ => {}
    }
    if rooms.is_empty()
        && messages.is_empty()
        && bans.is_empty()
        && positions.is_empty()
        && invites.is_empty()
    {
        return false;
    }
    let hidden = ctx.store.hidden_rooms().await;
    let state = ctx.store.state();
    let room_hidden = |key: &str| {
        state
            .rooms()
            .get(key)
            .is_some_and(|room| hidden.contains(&room.uri))
    };
    rooms.iter().any(|k| room_hidden(k))
        || messages.iter().any(|k| {
            state
                .messages()
                .get(*k)
                .is_some_and(|m| room_hidden(&m.room))
        })
        || bans
            .iter()
            .any(|k| state.bans().get(*k).is_some_and(|b| room_hidden(&b.room)))
        || positions.iter().any(|k| {
            state
                .read_positions()
                .get(*k)
                .is_some_and(|r| room_hidden(&r.room))
        })
        || invites.iter().any(|n| {
            state
                .invites
                .iter()
                .any(|i| i.number == *n && i.room.as_deref().is_some_and(|u| hidden.contains(u)))
        })
}

// ---- Everything else ----

/// The limiter's source for a front end's `source` text, or the
/// connection's own, `connection`, without one (decisions mimid-1wgh.274,
/// mimid-1wgh.334 item 3).
fn source_of(connection: IpAddr, source: Option<&str>) -> Result<IpAddr, Refused> {
    match source {
        None => Ok(connection),
        Some(text) => text
            .parse::<IpAddr>()
            .or_else(|_| text.parse::<SocketAddr>().map(|a| a.ip()))
            .map_err(|_| {
                refused(
                    ErrorCode::InvalidArguments,
                    "source is not an IP address or a socket address",
                )
            }),
    }
}

fn reference(octets: Option<Vec<u8>>, what: &str) -> Result<Option<[u8; 10]>, Refused> {
    octets
        .map(|v| {
            <[u8; 10]>::try_from(v.as_slice()).map_err(|_| {
                refused(
                    ErrorCode::InvalidArguments,
                    format!("{what} is not 10 octets"),
                )
            })
        })
        .transpose()
}

fn payload(value: Value) -> Reply {
    Payload::new(value)
        .map(Some)
        .map_err(|e| refused(ErrorCode::ServerFail, e.to_string()))
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(k, v)| (text(k), v)).collect())
}

fn hex(octets: &[u8]) -> String {
    use std::fmt::Write;
    octets.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn not_found(what: &str) -> Refused {
    refused(ErrorCode::NotFound, format!("no such {what}"))
}

/// A failed read of the blob store for a front-end request. A missing
/// blob and an agent with no blob store are `notFound` (decision
/// mimid-1wgh.276 item 2); anything else is `serverFail`, logged as
/// HTTP's blob failures are (`http::blob_store_failed`).
fn blob_access_failed(operation: &'static str, error: BlobAccessError) -> Refused {
    let code = match &error {
        BlobAccessError::NoBlobStore => ErrorCode::NotFound,
        _ => {
            tracing::error!(
                name: "agent_blob_store_failed",
                operation,
                error = &error as &dyn std::error::Error,
                "the blob store failed"
            );
            ErrorCode::ServerFail
        }
    };
    refused(code, with_causes(&error))
}

/// A page of history cut to fit one frame, keeping the messages nearest
/// the point (decision mimid-1wgh.275).
fn fit(messages: Vec<HistoryEntry>, direction: Direction) -> (Vec<HistoryEntry>, bool) {
    let sizes: Vec<usize> = messages
        .iter()
        .map(|m| match m {
            HistoryEntry::Message(image) => cbor::encode(image.value()).len() + 1,
            HistoryEntry::Stub(stub) => stub_len(stub),
            _ => FRAME_BUDGET,
        })
        .collect();
    let mut keep = 0;
    let mut used = 0;
    let order: Box<dyn Iterator<Item = &usize>> = match direction {
        Direction::Before => Box::new(sizes.iter().rev()),
        Direction::After => Box::new(sizes.iter()),
    };
    for size in order {
        if used + size > FRAME_BUDGET {
            break;
        }
        used += size;
        keep += 1;
    }
    let cut = keep < messages.len();
    let kept = match direction {
        Direction::Before => messages[messages.len() - keep..].to_vec(),
        Direction::After => messages[..keep].to_vec(),
    };
    (kept, cut)
}

#[allow(
    clippy::too_many_lines,
    reason = "one arm per request type, each a few lines: the table of the module documentation"
)]
async fn answer(ctx: &Ctx, op: Op) -> Reply {
    let store = &ctx.store;
    if names_hidden(ctx, &op).await {
        return Err(not_found("room or record"));
    }
    let failed = |e: ActionError| action_refused(&e);
    match op {
        Op::History {
            room,
            message,
            time,
            direction,
            limit,
        } => {
            let point = match (message, time) {
                (Some(message), _) => Point::Message(message),
                (None, Some(time)) => Point::Time(time),
                (None, None) => Point::Edge,
            };
            let way = match direction {
                Direction::Before => StoreDirection::Before,
                Direction::After => StoreDirection::After,
            };
            let limit = usize::try_from(limit).unwrap_or(usize::MAX);
            let page = store.history(&room, &point, way, limit).map_err(failed)?;
            let entries: Vec<HistoryEntry> =
                page.messages.iter().filter_map(history_entry).collect();
            let (messages, cut) = fit(entries, direction);
            Ok(Some(
                HistoryPage {
                    messages,
                    more: page.more || cut,
                    extra: Vec::new(),
                }
                .to_payload(),
            ))
        }
        Op::AttachmentLink {
            message,
            blob_id,
            lifetime,
        } => match store.attachment_link(&message, &blob_id, Duration::from_secs(lifetime)) {
            Some(url) => Ok(Some(
                Link {
                    url,
                    extra: Vec::new(),
                }
                .to_payload(),
            )),
            None => Err(not_found("attachment")),
        },
        Op::BlobPut {
            upload,
            size,
            data,
            last,
        } => blob_put(ctx, upload, size, data, last).await,
        Op::BlobGet { blob_id, offset } => match StoreApi::blob_get(&**store, &blob_id).await {
            Ok(Some(content)) => {
                let size = content.len() as u64;
                let start = usize::try_from(offset)
                    .ok()
                    .filter(|o| *o <= content.len())
                    .ok_or_else(|| {
                        refused(ErrorCode::InvalidArguments, "offset is past the blob's end")
                    })?;
                let end = start.saturating_add(BLOB_CHUNK_LEN).min(content.len());
                Ok(Some(
                    BlobChunk {
                        data: content[start..end].to_vec(),
                        size,
                        extra: Vec::new(),
                    }
                    .to_payload(),
                ))
            }
            Ok(None) => Err(not_found("blob")),
            Err(e) => Err(blob_access_failed("BlobGet", e)),
        },
        Op::BlobInfo { blob_id } => match StoreApi::blob_info(&**store, &blob_id).await {
            Ok(Some(info)) => Ok(Some(
                BlobInfo {
                    blob_id: info.id.as_str().to_owned(),
                    size: info.size,
                    sha256: info.sha256,
                    extra: Vec::new(),
                }
                .to_payload(),
            )),
            Ok(None) => Err(not_found("blob")),
            Err(e) => Err(blob_access_failed("BlobInfo", e)),
        },
        Op::Service { text } => {
            let lines = mimid_agent_store::service::run_for_socket(
                Arc::clone(store),
                Some(Arc::clone(&ctx.credentials)),
                &format!("{} ({})", ctx.front_end, ctx.login.name),
                &format!(
                    "{} via mimid-agent {}",
                    ctx.front_end,
                    env!("CARGO_PKG_VERSION")
                ),
                &text,
            )
            .await;
            Ok(Some(
                ServiceReply {
                    lines,
                    extra: Vec::new(),
                }
                .to_payload(),
            ))
        }
        Op::Login { secret, source } => {
            let source = source_of(ctx.source, source.as_deref())?;
            // Across users (docs/design/multi-user-agent.md §4); a login of
            // a user other than this socket's store's is none here, as in
            // the agent's own front ends (§3), until front-end sessions
            // serve several (bead mimid-g7qi).
            let logins = Arc::clone(ctx.credentials.logins());
            let name =
                mimid_agent_store::credentials::login_name(secret.expose()).map(str::to_owned);
            let check = super::check_credential(
                move || {
                    #[cfg(feature = "test-panics")]
                    super::test_credential_check(secret.expose());
                    logins.check_plain(secret.expose(), None)
                },
                &ctx.front_end,
                source,
                "plain",
            )
            .await;
            let (login, reason) = match check {
                Ok(login) => (login.filter(|login| ctx.bound(login)), "no-such-credential"),
                Err(_) => (None, "check-failed"),
            };
            match login {
                Some(login) => {
                    ctx.note_login(&login, "plain", source);
                    Ok(Some(
                        Credential {
                            id: login.id.0,
                            name: login.name,
                            extra: Vec::new(),
                        }
                        .to_payload(),
                    ))
                }
                None => {
                    ctx.login_failed(source, "plain", reason, name.as_deref())
                        .await;
                    Err(refused(ErrorCode::Unauthorized, "no such credential"))
                }
            }
        }
        Op::ScramStart {
            client_first,
            source,
        } => {
            let source = source_of(ctx.source, source.as_deref())?;
            let session = {
                let mut scram = lock(&ctx.scram);
                scram.retain_live(Instant::now());
                if scram.open.len() >= flow::MAX_SCRAM_SESSIONS {
                    return Err(refused(
                        ErrorCode::RateLimited,
                        "too many SCRAM exchanges open on this connection",
                    ));
                }
                let first = ctx
                    .shared
                    .logins
                    .scram_start(&client_first)
                    .map_err(|e| refused(ErrorCode::InvalidArguments, e.to_string()))?;
                scram.next += 1;
                let session = scram.next;
                let server_first = first.message().as_bytes().to_vec();
                scram.open.insert(
                    session,
                    ScramSession {
                        first,
                        source,
                        started: Instant::now(),
                    },
                );
                (session, server_first)
            };
            Ok(Some(
                ScramChallenge {
                    session: session.0,
                    server_first: session.1,
                    extra: Vec::new(),
                }
                .to_payload(),
            ))
        }
        Op::ScramFinish {
            session,
            client_final,
        } => {
            let open = lock(&ctx.scram).take_live(session, Instant::now());
            let Some(open) = open else {
                return Err(not_found("SCRAM exchange"));
            };
            match ctx
                .shared
                .logins
                .scram_finish(&open.first, client_final.expose())
                .and_then(|(login, last)| {
                    if ctx.bound(&login) {
                        Ok((login, last))
                    } else {
                        Err(ScramError::Proof)
                    }
                }) {
                Ok((login, server_final)) => {
                    ctx.note_login(&login, "scram-sha-256", open.source);
                    Ok(Some(
                        ScramFinal {
                            credential: Credential {
                                id: login.id.0,
                                name: login.name,
                                extra: Vec::new(),
                            },
                            server_final: server_final.into_bytes(),
                            extra: Vec::new(),
                        }
                        .to_payload(),
                    ))
                }
                Err(error @ (ScramError::Proof | ScramError::Nonce)) => {
                    ctx.login_failed(
                        open.source,
                        "scram-sha-256",
                        "no-such-credential",
                        Some(open.first.username()),
                    )
                    .await;
                    Err(refused(ErrorCode::Unauthorized, error.to_string()))
                }
                Err(error) => Err(refused(ErrorCode::InvalidArguments, error.to_string())),
            }
        }
        Op::CredentialActive { credential } => {
            // Decision mimid-1wgh.382: true only for an active credential
            // of this connection's user or the agent token; an id of
            // another user's is false, as one never issued is, so the
            // answer says nothing of other users' credentials. One that
            // is active joins those the connection was told of, so its
            // revocation is pushed (§4.5).
            let id = CredentialId(credential);
            let active = ctx.credentials.is_active(id)
                && (id.0 < 0 || ctx.credentials.list().iter().any(|c| c.id == id));
            if active {
                lock(&ctx.seen).insert(id);
            }
            Ok(Some(Payload::new(Value::Bool(active)).map_err(|e| {
                refused(ErrorCode::ServerFail, e.to_string())
            })?))
        }
        Op::Ping => {
            // Decision mimid-1wgh.132: answered once the agent is free.
            drop(store.agent().lock().await);
            Ok(None)
        }
        Op::RecordCounts => {
            let counts = store.record_counts();
            Ok(Some(
                RecordCounts {
                    rooms_active: counts.rooms_active as u64,
                    rooms_leaving: counts.rooms_leaving as u64,
                    rooms_left: counts.rooms_left as u64,
                    messages: counts.messages as u64,
                    people: counts.people as u64,
                    invites_pending: counts.invites_pending as u64,
                    change_feed_at: counts.change_feed_at,
                    extra: Vec::new(),
                }
                .to_payload(),
            ))
        }
        Op::CreateRoom {
            key,
            name,
            invite,
            discoverable,
            open_join,
        } => {
            let access = RoomAccess {
                discoverable: discoverable.unwrap_or(false),
                open_join: open_join.unwrap_or(false),
            };
            let (room, outcome) = store
                .create_room_with_outcome(key, &name, access, &invite)
                .await
                .map_err(failed)?;
            let mut result = action_result(ctx.version, outcome)?;
            result.record = image_of(&room, "room", &room.key);
            action(result)
        }
        Op::OpenDirect { key, user } => {
            let (room, made, outcome) = store
                .open_direct_with_outcome(key, &user)
                .await
                .map_err(failed)?;
            let mut result = action_result(ctx.version, outcome)?;
            result.record = image_of(&room, "room", &room.key);
            result.changed = Some(made);
            action(result)
        }
        Op::ChangeMembers {
            room,
            invite,
            remove,
            roles,
            leave,
        } => {
            let mut changes = MemberChanges::new();
            changes.invite = invite.unwrap_or_default();
            changes.remove = remove.unwrap_or_default();
            changes.roles = roles
                .unwrap_or_default()
                .into_iter()
                .map(|change| {
                    let role = match change.role {
                        Role::Admin => StoreRole::Admin,
                        Role::Member => StoreRole::Member,
                    };
                    (change.user, role)
                })
                .collect();
            changes.leave = leave.unwrap_or(false);
            let done = store
                .change_members(&room, &changes)
                .await
                .map_err(failed)?;
            action(action_result(ctx.version, done)?)
        }
        Op::SetSubject { room, subject } => {
            let done = store.set_subject(&room, &subject).await.map_err(failed)?;
            action(ActionResult {
                outcome: Some(outcome(done)),
                ..ActionResult::default()
            })
        }
        Op::Leave { room } => {
            let done = store.leave(&room).await.map_err(failed)?;
            action(ActionResult {
                outcome: Some(outcome(done)),
                ..ActionResult::default()
            })
        }
        Op::Kick { room, users } => {
            let done = store.kick(&room, &users).await.map_err(failed)?;
            action(ActionResult {
                outcome: Some(outcome(done)),
                ..ActionResult::default()
            })
        }
        Op::ForgetRoom { room } => action(ActionResult {
            changed: Some(store.forget_room(&room).await.is_some()),
            ..ActionResult::default()
        }),
        Op::HideRoom { room } => {
            store.hide_room(&room).await.map_err(failed)?;
            Ok(None)
        }
        Op::Send {
            key,
            room,
            text,
            body_type,
            files,
            expiry,
            in_reply_to,
            in_reply_to_version,
            topic,
        } => {
            let files: Vec<StoreFile> = files
                .unwrap_or_default()
                .into_iter()
                .map(|f| StoreFile::new(f.blob_id, f.media_type, f.file_name))
                .collect();
            let mut options = SendOptions::new();
            options.body_type = match body_type {
                Some(BodyType::Markdown) => mimid_agent_store::content::BodyType::Markdown,
                _ => mimid_agent_store::content::BodyType::Plain,
            };
            if let Some(expiry) = expiry {
                options.expiry = StoreExpiry {
                    sender_expires_at: expiry.sender_expires_at,
                    burn_on_read: expiry.burn_on_read.unwrap_or(false),
                    expires_after_read_seconds: expiry
                        .expires_after_read_seconds
                        .map(|s| {
                            u32::try_from(s).map_err(|_| {
                                refused(
                                    ErrorCode::InvalidArguments,
                                    "expiresAfterReadSeconds is too large",
                                )
                            })
                        })
                        .transpose()?,
                };
            }
            options.in_reply_to = in_reply_to;
            options.in_reply_to_version = reference(in_reply_to_version, "inReplyToVersion")?;
            options.topic = match topic {
                Topic::OfReply => StoreTopic::OfReply,
                Topic::Absent => StoreTopic::Absent,
                Topic::Id(id) => StoreTopic::Id(id),
            };
            let message = store
                .send_message(key, &room, &text, &files, &options)
                .await
                .map_err(failed)?;
            action(ActionResult {
                record: image_of(&message, "message", &message.key),
                ..ActionResult::default()
            })
        }
        Op::Edit {
            message,
            text,
            body_type,
        } => {
            let body_type = match body_type {
                BodyType::Plain => mimid_agent_store::content::BodyType::Plain,
                BodyType::Markdown => mimid_agent_store::content::BodyType::Markdown,
            };
            let (message, done) = store
                .edit(&message, &text, body_type)
                .await
                .map_err(failed)?;
            action(ActionResult {
                record: image_of(&message, "message", &message.key),
                outcome: Some(outcome(done)),
                ..ActionResult::default()
            })
        }
        Op::Retract { message } => {
            let (message, done) = store.retract(&message).await.map_err(failed)?;
            action(ActionResult {
                record: image_of(&message, "message", &message.key),
                outcome: Some(outcome(done)),
                ..ActionResult::default()
            })
        }
        Op::React {
            key,
            message,
            version,
            reaction,
        } => {
            let version = reference(version, "version")?;
            let (message, done) = store
                .react(key, &message, version.as_ref(), &reaction)
                .await
                .map_err(failed)?;
            action(ActionResult {
                record: image_of(&message, "message", &message.key),
                outcome: Some(outcome(done)),
                ..ActionResult::default()
            })
        }
        Op::Unreact { message, reaction } => {
            let (message, done) = store.unreact(&message, &reaction).await.map_err(failed)?;
            action(ActionResult {
                record: image_of(&message, "message", &message.key),
                outcome: Some(outcome(done)),
                ..ActionResult::default()
            })
        }
        Op::DeleteMessage { message } => action(ActionResult {
            changed: Some(store.delete_message(&message).is_some()),
            ..ActionResult::default()
        }),
        Op::Ban {
            key,
            room,
            user,
            reason,
            expires_at,
        } => {
            let (ban, done) = store
                .ban(key, &room, &user, reason, expires_at)
                .await
                .map_err(failed)?;
            action(ActionResult {
                record: image_of(&ban, "ban", &ban.key),
                outcome: Some(outcome(done)),
                ..ActionResult::default()
            })
        }
        Op::SetBanTerms {
            ban,
            reason,
            expires_at,
        } => action(ActionResult {
            changed: Some(store.set_ban_terms(&ban, reason, expires_at)),
            ..ActionResult::default()
        }),
        Op::Unban { ban } => match store.unban(&ban).await.map_err(failed)? {
            Some((ban, done)) => action(ActionResult {
                record: image_of(&ban, "ban", &ban.key),
                outcome: Some(outcome(done)),
                ..ActionResult::default()
            }),
            None => action(ActionResult::default()),
        },
        Op::Report {
            messages,
            reason,
            note,
        } => {
            let reported = store
                .report(&messages, mimid_agent_core::AbuseType(reason), &note)
                .await
                .map_err(failed)?;
            let outcome = match reported.outcome {
                mimid_agent_core::ReportOutcome::Accepted => "accepted",
                mimid_agent_core::ReportOutcome::NotAllowed => "notAllowed",
                mimid_agent_core::ReportOutcome::UnverifiedMessage => "unverifiedMessage",
                _ => "refused",
            };
            let value = map(vec![
                ("room", text(&reported.room)),
                ("outcome", text(outcome)),
            ]);
            action(ActionResult {
                value: payload(value)?,
                ..ActionResult::default()
            })
        }
        Op::AddPerson {
            key,
            user,
            display_name,
        } => {
            let person = store.add_person(key, &user, display_name);
            action(ActionResult {
                record: image_of(&person, "person", &person.key),
                ..ActionResult::default()
            })
        }
        Op::RenamePerson {
            person,
            display_name,
        } => action(ActionResult {
            changed: Some(store.rename_person(&person, display_name)),
            ..ActionResult::default()
        }),
        Op::BlockPerson { person, blocked } => action(ActionResult {
            changed: Some(store.block_person(&person, blocked)),
            ..ActionResult::default()
        }),
        Op::ForgetPerson { person } => action(ActionResult {
            changed: Some(store.forget_person(&person).is_some()),
            ..ActionResult::default()
        }),
        Op::SetReadPosition {
            key,
            room,
            message,
            at,
        } => {
            let position = store.set_read_position(key, room, message, at);
            action(ActionResult {
                record: image_of(&position, "readPosition", &position.key),
                ..ActionResult::default()
            })
        }
        Op::ForgetReadPosition { key } => action(ActionResult {
            changed: Some(store.forget_read_position(&key).is_some()),
            ..ActionResult::default()
        }),
        Op::SetMessageExpiry { room, seconds } => action(ActionResult {
            changed: Some(store.set_message_expiry(&room, seconds)),
            ..ActionResult::default()
        }),
        Op::MarkRead { message, at } => action(ActionResult {
            // Whether the read was recorded. It used to be whether the
            // read started the message's expiry, so an ordinary message
            // -- one with no read rule -- was recorded and reported
            // here as `changed: false` (bead mimid-hehk.238 item 1).
            changed: Some(store.mark_read(&message, at).recorded()),
            ..ActionResult::default()
        }),
        Op::Allow { user } => {
            store.allow(&user).await.map_err(failed)?;
            Ok(None)
        }
        Op::Deny { user } => {
            store.deny(&user).await.map_err(failed)?;
            Ok(None)
        }
        Op::Consents => {
            let consents = store.consents().await.map_err(failed)?;
            let value = Value::Array(
                consents
                    .iter()
                    .map(|c| {
                        let mut entries = vec![
                            ("id", text(&c.id)),
                            ("requester", text(&c.requester)),
                            ("target", text(&c.target)),
                            ("requested", Value::Bool(c.requested)),
                        ];
                        if let Some(room) = &c.room {
                            entries.push(("room", text(room)));
                        }
                        if let Some(decision) = &c.decision {
                            entries.push(("decision", text(decision)));
                        }
                        map(entries)
                    })
                    .collect(),
            );
            action(ActionResult {
                value: payload(value)?,
                ..ActionResult::default()
            })
        }
        Op::Devices => {
            let devices = store.devices().await.map_err(failed)?;
            let value = Value::Array(
                devices
                    .iter()
                    .map(|d| {
                        map(vec![
                            ("id", text(&d.id)),
                            ("signatureKey", Value::Text(hex(&d.signature_key))),
                            ("thisDevice", Value::Bool(d.this_device)),
                        ])
                    })
                    .collect(),
            );
            action(ActionResult {
                value: payload(value)?,
                ..ActionResult::default()
            })
        }
        Op::ForgetDevice { device } => {
            let forgotten = store.forget_device(&device).await.map_err(failed)?;
            let value = map(vec![
                (
                    "removedFrom",
                    Value::Array(forgotten.removed_from.iter().map(|r| text(r)).collect()),
                ),
                (
                    "failed",
                    Value::Array(
                        forgotten
                            .failed
                            .iter()
                            .map(|(room, reason)| {
                                map(vec![("room", text(room)), ("reason", text(reason))])
                            })
                            .collect(),
                    ),
                ),
            ]);
            action(ActionResult {
                value: payload(value)?,
                ..ActionResult::default()
            })
        }
        Op::AcceptInvite { number } => {
            let room = store.accept_invite(number).await.map_err(failed)?;
            action(ActionResult {
                value: payload(Value::Text(room))?,
                ..ActionResult::default()
            })
        }
        Op::DeclineInvite { number } => {
            store.decline_invite(number).await.map_err(failed)?;
            Ok(None)
        }
        Op::StartCall { key, parent, among } => {
            let (room, outcome) = store
                .start_call_with_outcome(key, &parent, among.as_deref())
                .await
                .map_err(failed)?;
            let mut result = action_result(ctx.version, outcome)?;
            result.record = image_of(&room, "room", &room.key);
            action(result)
        }
        Op::SendCallSignal { room, kind, sdp } => {
            let kind = match kind {
                SignalKind::Offer => mimid_agent_core::SignalKind::Offer,
                SignalKind::Answer => mimid_agent_core::SignalKind::Answer,
                SignalKind::Candidate => mimid_agent_core::SignalKind::Candidate,
            };
            store
                .send_call_signal(&room, kind, &sdp)
                .await
                .map_err(failed)?;
            Ok(None)
        }
        Op::LookupRoom { uri, again } => {
            let entry = store
                .lookup_room(&uri, again.unwrap_or(false))
                .await
                .map_err(failed)?;
            let mut record = CatalogueRecord::from(entry);
            record.room.ext.clear();
            let key = record.room.uri.clone();
            action(ActionResult {
                record: image_of(&record, "catalogue", &key),
                ..ActionResult::default()
            })
        }
        Op::JoinCatalogueRoom { uri } => {
            let room = store.join_catalogue_room(&uri).await.map_err(failed)?;
            action(ActionResult {
                value: payload(Value::Text(room))?,
                ..ActionResult::default()
            })
        }
        Op::ForgetCatalogueRoom { uri } => action(ActionResult {
            changed: Some(store.forget_catalogue_room(&uri)),
            ..ActionResult::default()
        }),
        Op::SetRoomAccess {
            room,
            discoverable,
            open_join,
        } => {
            let done = store
                .set_room_access(&room, discoverable, open_join)
                .await
                .map_err(failed)?;
            action(ActionResult {
                outcome: Some(outcome(done)),
                ..ActionResult::default()
            })
        }
        // Load and Subscribe are `run`'s; a request type this agent does
        // not know never decodes.
        _ => Err(refused(
            ErrorCode::BadMessage,
            "not a request this agent answers",
        )),
    }
}

/// `BlobPut`: a chunk of an upload, kept until its last (decision
/// mimid-1wgh.276), and until it has been idle past its computed
/// deadline (bead mimid-hehk.288).
async fn blob_put(
    ctx: &Ctx,
    upload: Option<u64>,
    size: Option<u64>,
    data: Vec<u8>,
    last: bool,
) -> Reply {
    let now = TokioInstant::now();
    let content = {
        let mut uploads = lock(&ctx.uploads);
        // A new chunk is also a chance to drop uploads whose deadline
        // passed before the connection's timer was polled.
        let (expired, _) = uploads.expire(now);
        if expired > 0 {
            ctx.uploads_changed.notify_one();
        }
        let number = match upload {
            Some(number) => number,
            None => {
                if uploads.open.len() >= crate::MAX_CONCURRENT_UPLOAD {
                    return Err(refused(
                        ErrorCode::RateLimited,
                        "too many uploads open on this connection",
                    ));
                }
                uploads.next += 1;
                let number = uploads.next;
                uploads.insert(number, size, now);
                number
            }
        };
        let Some(open) = uploads.live_mut(number, now) else {
            // An unknown upload, or an idle one the connection's timer
            // has not reaped yet: both are notFound.
            ctx.uploads_changed.notify_one();
            return Err(not_found("upload"));
        };
        if open.content.len() + data.len() > crate::MAX_SIZE_UPLOAD {
            uploads.open.remove(&number);
            ctx.uploads_changed.notify_one();
            return Err(refused(
                ErrorCode::TooLarge,
                format!("a blob is at most {} octets", crate::MAX_SIZE_UPLOAD),
            ));
        }
        // Empty chunks are not progress: they must not keep an
        // abandoned upload's bytes alive (bead mimid-hehk.288).
        if !data.is_empty() {
            open.content.extend_from_slice(&data);
            open.touch(now);
        }
        if !last {
            let reply = BlobUpload {
                upload: number,
                extra: Vec::new(),
            }
            .to_payload();
            ctx.uploads_changed.notify_one();
            return Ok(Some(reply));
        }
        let Some(open) = uploads.open.remove(&number) else {
            return Err(not_found("upload"));
        };
        open.content
    };
    ctx.uploads_changed.notify_one();
    match StoreApi::blob_put(&*ctx.store, &content).await {
        Ok(info) => Ok(Some(
            BlobInfo {
                blob_id: info.id.as_str().to_owned(),
                size: info.size,
                sha256: info.sha256,
                extra: Vec::new(),
            }
            .to_payload(),
        )),
        // The quota of unreferenced blobs, as JMAP's upload answers 403
        // (bead mimid-hehk.291).
        Err(
            e @ mimid_agent_store::api::BlobAccessError::Blob(
                mimid_agent_store::blobs::BlobError::OverQuota,
            ),
        ) => Err(refused(ErrorCode::Forbidden, with_causes(&e))),
        Err(e) => Err(refused(ErrorCode::ServerFail, with_causes(&e))),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex, PoisonError};

    use super::{BlobAccessError, ErrorCode, blob_access_failed};
    use mimid_agent_store::blobs::BlobError;

    /// A consent-request outcome carries the pending invitee, one or a
    /// batch, in the result's value (decision mimid-1wgh.369).
    #[test]
    fn consent_outcomes_carry_their_pending_invitees() {
        use super::{StoreOutcome, action_result};
        use mimid_agent_store::action::PendingConsent;
        use mimid_frontend::cbor::Value;
        use mimid_frontend::result::{ConsentRequest, Outcome};

        let one = action_result(
            mimid_frontend::VERSION,
            StoreOutcome::ConsentRequested {
                user: "mimi://a/u/b".to_owned(),
                room: "mimi://a/r/one".to_owned(),
                already_pending: false,
            },
        )
        .unwrap();
        assert_eq!(one.outcome, Some(Outcome::ConsentRequested));
        let value = one.value.expect("a single pending consent");
        assert_eq!(
            ConsentRequest::from_value(value.value()),
            Some(ConsentRequest {
                user: "mimi://a/u/b".to_owned(),
                room: "mimi://a/r/one".to_owned(),
                already_pending: false,
            })
        );

        let batch = action_result(
            mimid_frontend::VERSION,
            StoreOutcome::ConsentRequestedBatch {
                pending: vec![
                    PendingConsent::new(
                        "mimi://a/u/b".to_owned(),
                        "mimi://a/r/one".to_owned(),
                        false,
                    ),
                    PendingConsent::new(
                        "mimi://a/u/c".to_owned(),
                        "mimi://a/r/two".to_owned(),
                        true,
                    ),
                ],
            },
        )
        .unwrap();
        assert_eq!(batch.outcome, Some(Outcome::ConsentRequested));
        let Value::Map(entries) = batch.value.expect("a batch").into_value() else {
            panic!("not a map");
        };
        let Some((_, Value::Array(pending))) = entries
            .iter()
            .find(|(key, _)| matches!(key, Value::Text(key) if key == "pendingConsents"))
        else {
            panic!("no pendingConsents: {entries:?}");
        };
        assert_eq!(pending.len(), 2);
        assert_eq!(
            ConsentRequest::from_value(&pending[1]),
            Some(ConsentRequest {
                user: "mimi://a/u/c".to_owned(),
                room: "mimi://a/r/two".to_owned(),
                already_pending: true,
            })
        );
    }

    /// A `tracing` writer into a shared buffer.
    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Only the absence of a blob store stays `notFound`; the store's
    /// own failures are `serverFail`, and the one that is a failure is
    /// logged by name (decision mimid-1wgh.276 item 2).
    #[test]
    fn only_no_blob_store_stays_not_found() {
        let capture = Capture::default();
        let writer = capture.clone();
        let subscriber = mimid_telemetry::logging::json_subscriber(
            tracing_subscriber::EnvFilter::new("mimid_agent=error"),
            move || writer.clone(),
        );
        let failed = tracing::subscriber::with_default(subscriber, || {
            let no_store = blob_access_failed("BlobGet", BlobAccessError::NoBlobStore);
            assert_eq!(no_store.code, ErrorCode::NotFound);
            assert!(
                no_store
                    .text
                    .is_some_and(|text| text.contains("no blob store")),
                "the caller is told why"
            );

            blob_access_failed("BlobInfo", BlobAccessError::Blob(BlobError::OverQuota))
        });
        assert_eq!(failed.code, ErrorCode::ServerFail);

        let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<serde_json::Value> = log
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 1, "only the failure is logged: {log}");
        assert_eq!(lines[0]["event"], "agent_blob_store_failed", "{log}");
        assert_eq!(lines[0]["fields"]["operation"], "BlobInfo", "{log}");
    }

    /// Four SCRAM exchanges may be open on one connection; a fifth is
    /// rate limited. Open exchanges stop counting, and an exchange can
    /// no longer be finished, once their minute has passed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scram_exchanges_are_capped_and_expire() {
        use super::{Ctx, answer, lock};
        use crate::Config;
        use crate::frontend_socket::Shared;
        use crate::test_common as common;
        use common::{ALICE, Running, config_toml, server};
        use mimid_frontend::result::{AnswerResult, ScramChallenge};
        use mimid_frontend::{ErrorCode, Op, VERSION};
        use std::time::{Duration, Instant};
        use tokio::sync::{mpsc, watch};

        async fn start(ctx: &Ctx, nonce: u64) -> super::Reply {
            answer(
                ctx,
                Op::ScramStart {
                    client_first: format!("n,,n=alice,r=nonce-{nonce}").into_bytes(),
                    source: None,
                },
            )
            .await
        }

        let dir = tempfile::tempdir().unwrap();
        let server = server(dir.path(), &[ALICE]).await;
        let config = Config::parse(&config_toml(&server, ALICE, dir.path(), "never", "")).unwrap();
        let running = Running::start(&config).await;
        let shared = Shared::new(Arc::clone(running.credentials.logins()));
        shared.add_user(Arc::clone(&running.store), Arc::clone(&running.credentials));
        let login = shared
            .logins
            .check_hello(running.token().as_bytes())
            .unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let (_closed_tx, closed) = watch::channel(false);
        let (_stop_tx, stop) = watch::channel(false);
        let (_user_stopped_tx, user_stopped) = watch::channel(false);
        let ctx = Ctx::new(
            Arc::clone(&shared),
            (Arc::clone(&running.store), Arc::clone(&running.credentials)),
            tx,
            login,
            "test".to_owned(),
            "one".to_owned(),
            "127.0.0.1".parse().unwrap(),
            VERSION,
            closed,
            stop,
            user_stopped,
        );

        let mut nonce = 0;
        for _ in 0..4 {
            assert!(start(&ctx, nonce).await.is_ok());
            nonce += 1;
        }
        let limited = start(&ctx, nonce).await.unwrap_err();
        assert_eq!(limited.code, ErrorCode::RateLimited);
        nonce += 1;

        // At 59 s the four exchanges are live; at 61 s none is.
        let now = Instant::now();
        {
            let mut scram = lock(&ctx.scram);
            for session in scram.open.values_mut() {
                session.started = now - Duration::from_secs(59);
            }
            scram.retain_live(now);
            assert_eq!(scram.open.len(), 4);
            for session in scram.open.values_mut() {
                session.started = now - Duration::from_secs(61);
            }
            scram.retain_live(now);
            assert!(scram.open.is_empty());
        }

        // The same boundary for finishing an exchange.
        let challenge = start(&ctx, nonce).await.unwrap().unwrap();
        let challenge = ScramChallenge::from_payload(challenge).unwrap();
        {
            let mut scram = lock(&ctx.scram);
            let mut session = scram.open.remove(&challenge.session).unwrap();
            session.started = now - Duration::from_secs(59);
            scram.open.insert(challenge.session, session);
            let mut session = scram
                .take_live(challenge.session, now)
                .expect("an exchange 59 s old is live");
            session.started = now - Duration::from_secs(61);
            scram.open.insert(challenge.session, session);
            assert!(
                scram.take_live(challenge.session, now).is_none(),
                "an exchange 61 s old is past its lifetime"
            );
        }
        running.stop().await;
    }

    /// An upload's idle bound is not a flat constant: it grows with the
    /// declared size, and an undeclared size gets the largest bound.
    #[test]
    fn an_uploads_idle_bound_is_computed_from_its_declared_size() {
        use super::{UPLOAD_FLOOR_RATE, upload_idle_lifetime};
        use mimid_frontend::flow;
        use std::time::Duration;

        let base = flow::SCRAM_SESSION_LIFETIME;
        let one_unit = upload_idle_lifetime(Some(UPLOAD_FLOOR_RATE));
        let two_units = upload_idle_lifetime(Some(2 * UPLOAD_FLOOR_RATE));
        assert_eq!(one_unit, base + Duration::from_secs(1));
        assert_eq!(two_units, base + Duration::from_secs(2));
        assert!(two_units > one_unit);

        let largest = upload_idle_lifetime(None);
        assert_eq!(
            largest,
            upload_idle_lifetime(Some(
                u64::try_from(crate::MAX_SIZE_UPLOAD).unwrap_or(u64::MAX)
            )),
            "an undeclared size is the largest blob"
        );
        assert!(
            largest > two_units,
            "the bound grows with the declared size"
        );
        assert_eq!(
            upload_idle_lifetime(Some(u64::MAX)),
            largest,
            "a declared size past the largest blob is capped at it"
        );
    }

    /// An upload idle past its computed deadline is dropped with its
    /// bytes; one that keeps receiving octets is not.
    #[tokio::test(start_paused = true)]
    async fn an_idle_upload_expires_and_a_progressing_one_does_not() {
        use super::{UPLOAD_FLOOR_RATE, Uploads, upload_idle_lifetime};
        use tokio::time::{Duration, Instant};

        let mut uploads = Uploads::default();
        let declared = 4 * UPLOAD_FLOOR_RATE;
        let lifetime = upload_idle_lifetime(Some(declared));
        uploads.insert(1, Some(declared), Instant::now());
        uploads
            .open
            .get_mut(&1)
            .unwrap()
            .content
            .extend_from_slice(&[0x5a; 32]);

        // One millisecond before the deadline it is still open.
        tokio::time::advance(lifetime - Duration::from_millis(1)).await;
        assert_eq!(uploads.expire(Instant::now()), (0, 0));
        assert_eq!(uploads.open[&1].content.len(), 32);

        // Progress re-arms it, so the same wait again still leaves it.
        let now = Instant::now();
        let open = uploads.open.get_mut(&1).unwrap();
        open.content.extend_from_slice(&[0x5a; 32]);
        open.touch(now);
        tokio::time::advance(lifetime - Duration::from_millis(1)).await;
        assert_eq!(uploads.expire(Instant::now()), (0, 0));
        assert_eq!(uploads.open[&1].content.len(), 64);

        // Idle from the last progress, it is gone at the deadline, and
        // its bytes are counted as released.
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(uploads.expire(Instant::now()), (1, 64));
        assert!(uploads.open.is_empty());
    }

    /// A burst of records too large for a frame writes one line, the
    /// first, and counts every one (bead mimid-hehk.199). The window is
    /// process-global, so this is the only test in this binary that
    /// provokes it, as nextest runs it.
    #[test]
    fn oversized_records_are_one_line_per_window() {
        use super::{RecordType, Refusal, stub_of};

        let value = serde_json::json!({});
        let before = Refusal::FrontendRecordTooLarge.total();
        mimid_telemetry::refusals::reset_test_clock();
        let captured = mimid_telemetry::logging::testing::lines(|| {
            for _ in 0..1_000 {
                assert!(
                    stub_of(RecordType::Message, "Message", "key", &value, 2_000_000).is_some()
                );
            }
            mimid_telemetry::refusals::advance_test_clock(mimid_telemetry::refusals::WINDOW);
            assert!(stub_of(RecordType::Message, "Message", "key", &value, 2_000_000).is_some());
        });
        mimid_telemetry::refusals::reset_test_clock();
        assert_eq!(Refusal::FrontendRecordTooLarge.total() - before, 1_001);
        assert_eq!(captured.len(), 2, "{captured:#?}");
        assert_eq!(captured[0]["level"], "WARN");
        assert_eq!(captured[0]["event"], "frontend_record_too_large");
        assert_eq!(captured[0]["fields"]["record"], "Message");
        assert_eq!(captured[0]["fields"]["key"], "key");
        assert_eq!(captured[0]["fields"]["suppressed"], 0);
        assert_eq!(
            captured[1]["fields"]["suppressed"], 999,
            "the line after the window carries the 999 suppressed"
        );
    }
}
