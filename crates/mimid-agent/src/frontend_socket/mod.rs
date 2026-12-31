//! The front-end protocol's transports (docs/design/agent-frontend-protocol.md
//! §4; decision mimid-1wgh.173; beads mimid-wmdj.1.3, mimid-wmdj.1.10,
//! mimid-wmdj.1.15):
//! the agent's side of the protocol between it and a front end that runs
//! as its own program, under `[frontend]`, every transport off by
//! default:
//!
//! - `enabled`: the Unix socket, at `<state_dir>/frontend.sock` or at
//!   `path` ([`FrontendSocket`]);
//! - `listen`: plain TCP on loopback, and `listen_tls`: TLS on any
//!   address with the agent's `[tls]` certificate ([`FrontendNet`]);
//! - `websocket`: a WebSocket at [`WEBSOCKET_PATH`], over TLS only, on a
//!   listener of its own on any address and, when that is on, on the
//!   agent's `[jmap] listen_tls` listener (the `websocket` module).
//!
//! The messages and their codec are mimid-frontend's; this module binds
//! the listeners, admits connections and answers them from the daemon's
//! [`Store`] and [`Credentials`]. Every transport shares one [`Shared`]:
//! the connection limits and the instance names are the agent's, not a
//! listener's (decision mimid-1wgh.334 item 4); the network transports
//! share one pool of places and the Unix socket has its own.
//!
//! # Starting and stopping the Unix socket
//!
//! [`FrontendSocket::bind`] runs in [`crate::Daemon::start`] after
//! `Agent::open` has taken the state directory's lock, so the default
//! path is this daemon's to replace: a second daemon on the same
//! directory is stopped by the lock before it looks at the path (note §6
//! item 1). It then:
//!
//! 1. refuses a path, or its temporary name ([`temp_path`]), of
//!    [`SUN_PATH_MAX`] octets or more, which a `sockaddr_un` cannot hold
//!    with its terminating NUL, rather than letting it be cut;
//! 2. requires the socket's directory to be mode 0700;
//! 3. removes a socket left at the path, or at the temporary name beside
//!    it, by a daemon that was killed, and refuses any other kind of file
//!    there (a regular file, a directory, a symbolic link). A socket that
//!    something still answers on is refused as in use, not removed: a
//!    configured path outside the state directory is not covered by its
//!    lock (decision mimid-1wgh.334 item 2);
//! 4. binds the socket at the temporary name, requires the directory's
//!    owner to be the socket's (the agent's uid), sets it to mode 0600
//!    and only then renames it to its path, so the path never names a
//!    socket of any other mode. The plan said to bind under a restrictive
//!    umask; the umask is the process's, so changing it while other
//!    threads make files and directories would give theirs the wrong mode
//!    too, and the workspace has no safe call for it. The rename gives
//!    the same guarantee for this socket alone (decision mimid-1wgh.273);
//! 5. reads the agent's uid from the socket it just made.
//!
//! The socket is removed when the [`FrontendSocket`] is dropped, which
//! [`FrontendSocket::serve`] does when the daemon stops, if the path
//! still names the socket this daemon bound.
//!
//! # Admitting a connection
//!
//! Authorization at this boundary happens in one place,
//! `connection::admit`, for every transport, in this order (decision
//! mimid-1wgh.264, which amends D4 of the plan):
//!
//! 1. on the Unix socket, the peer's uid, as the kernel gives it
//!    (`SO_PEERCRED`, through tokio's `UnixStream::peer_cred`), must be
//!    the agent's ([`peer_allowed`]); otherwise the connection is closed
//!    unanswered. TCP, TLS and the WebSocket have no uid: the hello's
//!    credential is their only gate (decision mimid-1wgh.273, as Mark
//!    reviewed it), and a WebSocket has passed the Host and Origin
//!    checks of the `websocket` module before its upgrade;
//! 2. over TCP, TLS and the WebSocket, the connection is counted by the
//!    credential limiter's unauthenticated caps
//!    ([`Limiter::admit`](mimid_agent_store::credentials::limits::Limiter::admit),
//!    shared with the IRC listeners) until its credential passes; one
//!    past them is answered `rateLimited` and closed. The Unix socket,
//!    whose peer is the agent's own uid, is not counted there (decision
//!    mimid-1wgh.275 as amended by bead mimid-hehk.295);
//! 3. the first frame must be `FrontEndHello` and arrive within
//!    [`flow::HELLO_TIMEOUT`]; one longer than [`flow::MAX_HELLO_LEN`]
//!    is answered `tooLarge` before it is decoded (bead mimid-hehk.11);
//!    a later version is answered `unsupportedVersion`;
//! 4. an agent that runs more than one user answers every hello
//!    `refused`, saying so, before any credential is looked at: the
//!    protocol carries no user, and serves an agent of one user until it
//!    has sessions (docs/design/multi-user-agent.md §5; bead
//!    mimid-g7qi);
//! 5. the hello's `credential`, the agent token or an app password, is
//!    checked by the credential table ([`Logins::check_hello`](mimid_agent_store::credentials::Logins::check_hello)),
//!    the one check every other listener of the agent makes. A missing,
//!    empty or wrong one is answered `unauthorized` after the delay the
//!    per-source limiter gives: the Unix socket counts as one loopback
//!    source ([`SOCKET_SOURCE`]; decision mimid-1wgh.274), any other
//!    transport as its peer's address (decision mimid-1wgh.334 item 3);
//! 6. the connection takes one of [`flow::MAX_CONNECTIONS`] places: the
//!    Unix socket's pool, or the one TCP, TLS and the WebSocket share.
//!    With its pool full it is answered `rateLimited` and closed. Taken
//!    only now, a place cannot be held by anyone without a credential,
//!    and a flood over the network cannot lock out the Unix socket
//!    (decision mimid-1wgh.275 as amended by bead mimid-hehk.295);
//! 7. an `instance` with a connection open already, over any transport,
//!    is answered `busy` (decision mimid-1wgh.266).
//!
//! The Unix socket's mode and its directory's are not the whole of the
//! authorization there, but the first of it: another user cannot reach
//! the socket at all.
//!
//! # Serving
//!
//! After `AgentHello` (`boot` from [`Store::boot`], decision
//! mimid-1wgh.263) every frame is a request, answered in any order, at
//! most [`flow::MAX_OUTSTANDING`] outstanding; one past it is answered
//! `rateLimited` at once. What each request maps to is `request`'s
//! table. Records go out through mimid-agent-store's `projection`: the
//! serde JSON form without `ext`, written as CBOR (decision
//! mimid-1wgh.261), and nothing of the user's self room in any frame.
//! A connection whose hello credential is revoked is sent
//! `CredentialRevoked` and closed; any other credential it was told of
//! (by `Login` or `ScramFinish`) is sent `CredentialRevoked` and the
//! connection stays.
//!
//! A request's id leaves `outstanding` before its answer is written
//! (`request::Ctx::finish`), so a front end that reads answers may
//! pipeline at once. A front end that does not read would otherwise
//! leave the agent accepting requests, each task holding its answer
//! while the writer is stuck (bead mimid-hehk.115). The connection stops
//! reading requests while it has [`MAX_REQUEST_TASKS`] request tasks,
//! and reads on once they drain; the writer's queue is bounded, so the
//! answers held are too.
//!
//! # Limitations
//!
//! - Unix only, as the whole workspace is (mimid-agent-core uses
//!   `std::os::unix` throughout).
//! - No `Account` record is sent: mimid-agent-store's projection has
//!   none, and the user's URI is in `AgentHello`.
//! - A record whose image does not fit in one frame, or that is no image
//!   (a float), is sent as its stub in `Load`, in its `Changed` and in a
//!   `History` page ([`mimid_frontend::RecordStub`]: type, key, size and
//!   room, no image), and logged as `frontend_record_too_large`
//!   (decision mimid-1wgh.275 item 4; decisions mimid-1wgh.330,
//!   mimid-1wgh.346). An answer's record holds an image only, so there
//!   such a record is left out, and logged the same way; its `Changed`
//!   carries the stub.
//! - `BlobGet` reads the whole blob for each chunk, and a `BlobPut` is
//!   held in memory until its last chunk, at most
//!   [`crate::MAX_SIZE_UPLOAD`] octets in [`crate::MAX_CONCURRENT_UPLOAD`]
//!   uploads per connection. An open upload expires after an idle time
//!   computed from its declared `size` and a 64 KiB/s floor rate, with
//!   the largest blob's bound when it declares none; each non-empty
//!   chunk re-arms that time. The connection's request loop drops an
//!   expired upload's bytes then, and drops every upload still open
//!   when the connection ends (bead mimid-hehk.288).
//! - A front end's store actions are not cancelled when its connection
//!   closes: one already handed to the store runs to its end, on a task
//!   of its own, holding a guard that a user's stop waits for. The stop
//!   is sent first, then the user's connections are closed and their
//!   guards waited for, so a request that ends at the stop is not waited
//!   for before it. Every other request (`Load`, `Subscribe`, the reads,
//!   logins and blob transfers) ends with the connection. An action's
//!   answer is written only if the connection is still there to write it.
//! - A connection that does not read stops being served new requests
//!   once [`MAX_REQUEST_TASKS`] of its request tasks are alive: a
//!   request already read may finish and leave `outstanding` before its
//!   answer is written, so `MAX_OUTSTANDING` alone bounds neither the
//!   tasks nor the answers they hold (bead mimid-hehk.115). The bound
//!   counts a long-lived `Subscribe` and store actions, including an
//!   action that outlives the connection, which keeps its own
//!   [`MAX_ACTIONS`] place. It resumes when the tasks drain; a front end
//!   that never reads holds its own connection, not the agent.
//! - A request whose task panics is logged as `agent_task_panicked`
//!   and, if it had not answered already, answered `serverFail`, with
//!   its id taken out of outstanding, so the connection stays usable
//!   (bead mimid-hehk.140). The panic is a bug, not a recoverable
//!   failure: what the task did before it is not rolled back.
//! - At most [`MAX_ACTIONS`] store actions run at once, including those
//!   whose connection has closed; one past that is answered
//!   `rateLimited`, and the connection stays.
//! - Plain TCP is plaintext, credential included: it is served on
//!   loopback only, where it is no worse than the HTTP listener.
//! - A TLS handshake that fails is counted nowhere, as on the HTTPS
//!   listener (`crate::https`); the limiter counts failed hellos.
//! - A network connection waiting for its hello takes one of the
//!   limiter's unauthenticated places, which the IRC listeners share, so
//!   strangers over the front-end protocol can fill the strangers' pool
//!   for IRC logins as IRC strangers can (loopback and sources that
//!   logged in before have pools of their own).
//! - The Unix socket's connections waiting for their hello are bounded
//!   by `HELLO_TIMEOUT` alone: only the agent's own uid can make them.
//! - A listener's own accept failures are logged through their
//!   [`Refusal`] variant, at most one line per window, and accepting
//!   waits a second, or until one of this loop's connections ends; a
//!   connection that ended before it was accepted is a DEBUG line (bead
//!   mimid-hehk.338).

mod connection;
mod net;
mod request;
mod websocket;

use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mimid_agent_store::Store;
use mimid_agent_store::credentials::{Credentials, Logins};
use mimid_frontend::flow;
use mimid_telemetry::refusals::Refusal;
use tokio::net::UnixListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;

pub(crate) use connection::{Input, Output, Peer, admit};
pub use net::FrontendNet;
pub(crate) use websocket::{FrontendWebSocket, WebSocketMount, websocket_router};

use crate::http::stopped;

/// The most octets of a Unix socket's path, its terminating NUL
/// included: `sun_path` of `sockaddr_un`, 108 on Linux and 104 on macOS
/// and the BSDs. A path of this many octets or more is refused.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const SUN_PATH_MAX: usize = 108;

/// The most octets of a Unix socket's path, its terminating NUL
/// included: `sun_path` of `sockaddr_un`, 108 on Linux and 104 on macOS
/// and the BSDs. A path of this many octets or more is refused.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub const SUN_PATH_MAX: usize = 104;

/// Runs a credential check on the blocking pool, where a miss costs one
/// PBKDF2 derivation. A check that cannot be made is a failure of the
/// authentication system, not a credential that does not match: its
/// `JoinError` is logged at ERROR with its source chain, and the caller
/// keeps it apart from a `None` answer (bead mimid-hehk.193).
pub(crate) async fn check_credential<T>(
    check: impl FnOnce() -> T + Send + 'static,
    front_end: &str,
    peer: std::net::IpAddr,
    mechanism: &'static str,
) -> Result<T, tokio::task::JoinError>
where
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(check).await {
        Ok(answer) => Ok(answer),
        Err(error) => {
            tracing::error!(
                name: "agent_login_check_failed",
                front_end,
                remote = %peer,
                mechanism,
                error = &error as &dyn std::error::Error,
                "the credential check failed"
            );
            Err(error)
        }
    }
}

/// Tests only: panics in the blocking task of a credential check given
/// this exact credential, so a failure of the check itself can be driven
/// apart from a wrong credential (bead mimid-hehk.193). Never compiled
/// into a build that ships.
#[cfg(feature = "test-panics")]
pub(crate) fn test_credential_check(presented: &[u8]) {
    if presented == b"mimid-test-only: panic" {
        panic!("a test-only credential check panicked");
    }
}

/// The name the socket is bound at before it is made 0600 and renamed to
/// [`flow::SOCKET_NAME`]: shorter than that name, so a path that fits
/// fits here too. INVENTED, NOT FROM SPEC (decision mimid-1wgh.273). A
/// configured path's is [`temp_path`]'s.
pub const TEMP_NAME: &str = "frontend.tmp";

/// The extension of the temporary name: the socket's file stem with it
/// is where the socket is bound before its rename ([`temp_path`]).
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.334 item 2).
pub const TEMP_EXTENSION: &str = "tmp";

/// The path the WebSocket transport is served at, on its own listener
/// and on the agent's `[jmap] listen_tls` listener. INVENTED, NOT FROM
/// SPEC (decision mimid-1wgh.273, Mark's review): under `/mimid/`, with
/// the agent's other routes of its own.
pub const WEBSOCKET_PATH: &str = "/mimid/frontend";

/// The source the per-source limiter counts a failed hello credential
/// on the Unix socket against: the socket is reached from this machine
/// only, so it is one loopback source, with the loopback threshold.
/// INVENTED, NOT FROM SPEC (decision mimid-1wgh.274).
pub const SOCKET_SOURCE: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

/// The most store actions that run at once over the front-end protocol,
/// including those whose connection has closed: two pools of
/// [`flow::MAX_CONNECTIONS`] connections (the Unix socket's and the
/// network's), each with [`flow::MAX_OUTSTANDING`] requests outstanding.
/// A closed connection's actions keep their places here, so a front end
/// reconnecting cannot leave an unbounded number running (bead
/// mimid-hehk.241). INVENTED, NOT FROM SPEC.
pub const MAX_ACTIONS: usize = 2 * flow::MAX_CONNECTIONS * flow::MAX_OUTSTANDING;

/// The most request tasks one connection may have alive, so that a front
/// end that does not read cannot make the agent accept requests, and
/// hold their answers, without limit (bead mimid-hehk.115). Twice
/// [`flow::MAX_OUTSTANDING`]: an answer leaves its request outstanding
/// before it is written, so a reading front end may pipeline at once,
/// and the second set is the room its answers take to drain. A
/// long-lived `Subscribe` and store actions count too. INVENTED, NOT
/// FROM SPEC: a fixed multiple of the protocol's outstanding limit, not
/// a limit the protocol defines.
pub const MAX_REQUEST_TASKS: usize = 2 * flow::MAX_OUTSTANDING;

/// A message on its way to the writer. In a `test-flow` build it carries
/// the count of the octets it holds from the sending task until the
/// writer has written it; in every other build it is the message alone.
#[cfg(not(feature = "test-flow"))]
pub(crate) type OutMessage = mimid_frontend::AgentMessage;

/// [`OutMessage`] from `message`.
#[cfg(not(feature = "test-flow"))]
pub(crate) fn out_message(message: mimid_frontend::AgentMessage) -> OutMessage {
    message
}

/// A message on its way to the writer. In a `test-flow` build it carries
/// the count of the octets it holds from the sending task until the
/// writer has written it; in every other build it is the message alone.
#[cfg(feature = "test-flow")]
pub(crate) struct OutMessage {
    message: mimid_frontend::AgentMessage,
    _charge: testing::AnswerBytes,
}

#[cfg(feature = "test-flow")]
impl OutMessage {
    /// The message, and the charge the writer holds until it has written
    /// it.
    pub(crate) fn into_parts(self) -> (mimid_frontend::AgentMessage, testing::AnswerBytes) {
        (self.message, self._charge)
    }
}

/// [`OutMessage`] from `message`, charged for its frame's octets.
#[cfg(feature = "test-flow")]
pub(crate) fn out_message(message: mimid_frontend::AgentMessage) -> OutMessage {
    let bytes = message.to_frame().map_or(0, |frame| frame.len());
    OutMessage {
        message,
        _charge: testing::AnswerBytes::new(bytes),
    }
}

/// What a `test-flow` build shows a test of the connection's flow: the
/// request tasks, the tasks waiting to write an answer, the octets of
/// answers held from then until written, and the frames read. It exists
/// for bead mimid-hehk.115's regression test, which needs the agent's
/// side of a front end that does not read without a guessed delay. No
/// build that ships has it.
#[cfg(feature = "test-flow")]
pub mod testing {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::Notify;

    static REQUEST_TASKS: AtomicUsize = AtomicUsize::new(0);
    static SENDING_TASKS: AtomicUsize = AtomicUsize::new(0);
    static QUEUED_ANSWER_BYTES: AtomicUsize = AtomicUsize::new(0);
    static INPUT_FRAMES: AtomicUsize = AtomicUsize::new(0);
    static FINISHED_REQUESTS: AtomicUsize = AtomicUsize::new(0);
    static CHANGED: Notify = Notify::const_new();
    static HOLD_WRITES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static RELEASE_WRITES: Notify = Notify::const_new();
    static WRITERS_WAITING: AtomicUsize = AtomicUsize::new(0);

    /// [`super::MAX_REQUEST_TASKS`].
    pub const MAX_REQUEST_TASKS: usize = super::MAX_REQUEST_TASKS;
    /// The most answers waiting for one connection's writer.
    pub const OUT_QUEUE: usize = super::connection::OUT_QUEUE;

    /// The request tasks alive on the connection, as the bound counts
    /// them: the local requests and the store actions.
    #[must_use]
    pub fn request_tasks() -> usize {
        REQUEST_TASKS.load(Ordering::SeqCst)
    }

    /// The request tasks waiting to hand an answer to the writer.
    #[must_use]
    pub fn sending_tasks() -> usize {
        SENDING_TASKS.load(Ordering::SeqCst)
    }

    /// The octets of answers held by a task waiting to send, in the
    /// writer's queue and being written.
    #[must_use]
    pub fn queued_answer_bytes() -> usize {
        QUEUED_ANSWER_BYTES.load(Ordering::SeqCst)
    }

    /// The frames the connection's request loop has read.
    #[must_use]
    pub fn input_frames() -> usize {
        INPUT_FRAMES.load(Ordering::SeqCst)
    }

    /// The requests whose answers have left `outstanding` and are on
    /// their way to the writer.
    #[must_use]
    pub fn finished_requests() -> usize {
        FINISHED_REQUESTS.load(Ordering::SeqCst)
    }

    /// Resolves after the next change to any of the counts. The counts
    /// are checked before and after taking this future, so a change that
    /// happened before it is awaited leaves a permit.
    pub async fn changed() {
        CHANGED.notified().await;
    }

    fn changed_now() {
        CHANGED.notify_one();
    }

    pub(crate) fn set_request_tasks(count: usize) {
        REQUEST_TASKS.store(count, Ordering::SeqCst);
        changed_now();
    }

    pub(crate) fn frame_read() {
        INPUT_FRAMES.fetch_add(1, Ordering::SeqCst);
        changed_now();
    }

    pub(crate) fn request_finished() {
        FINISHED_REQUESTS.fetch_add(1, Ordering::SeqCst);
        changed_now();
    }

    /// One request task waiting to hand its answer to the writer.
    pub(crate) struct Sending;

    impl Sending {
        pub(crate) fn new() -> Self {
            SENDING_TASKS.fetch_add(1, Ordering::SeqCst);
            changed_now();
            Self
        }
    }

    impl Drop for Sending {
        fn drop(&mut self) {
            SENDING_TASKS.fetch_sub(1, Ordering::SeqCst);
            changed_now();
        }
    }

    /// Holds the writer before its next frame, so a test can fill the
    /// queue exactly (bead mimid-hehk.108).
    pub fn hold_writes() {
        HOLD_WRITES.store(true, Ordering::SeqCst);
    }

    /// Lets a held writer write again.
    pub fn release_writes() {
        HOLD_WRITES.store(false, Ordering::SeqCst);
        RELEASE_WRITES.notify_waiters();
    }

    /// How many writers wait for [`release_writes`].
    #[must_use]
    pub fn writers_waiting() -> usize {
        WRITERS_WAITING.load(Ordering::SeqCst)
    }

    /// Waits while [`hold_writes`] is set.
    pub(crate) async fn before_write() {
        if !HOLD_WRITES.load(Ordering::SeqCst) {
            return;
        }
        WRITERS_WAITING.fetch_add(1, Ordering::SeqCst);
        changed_now();
        while HOLD_WRITES.load(Ordering::SeqCst) {
            let released = RELEASE_WRITES.notified();
            tokio::pin!(released);
            // Register before the last check, so a release between it and
            // the wait is not lost.
            released.as_mut().enable();
            if !HOLD_WRITES.load(Ordering::SeqCst) {
                break;
            }
            released.await;
        }
        WRITERS_WAITING.fetch_sub(1, Ordering::SeqCst);
        changed_now();
    }

    /// The octets of one answer, from its task's send until its write.
    pub(crate) struct AnswerBytes(usize);

    impl AnswerBytes {
        pub(crate) fn new(bytes: usize) -> Self {
            QUEUED_ANSWER_BYTES.fetch_add(bytes, Ordering::SeqCst);
            changed_now();
            Self(bytes)
        }
    }

    impl Drop for AnswerBytes {
        fn drop(&mut self) {
            QUEUED_ANSWER_BYTES.fetch_sub(self.0, Ordering::SeqCst);
            changed_now();
        }
    }
}

/// Why a front-end transport could not be set up.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SocketError {
    /// The socket's path, or its temporary name, does not fit in a
    /// `sockaddr_un`.
    #[error(
        "the front-end socket path {} is {len} octets; a Unix socket path must be shorter than \
         {max} octets here, so use a shorter state_dir or [frontend] path",
        path.display()
    )]
    PathTooLong {
        /// The path.
        path: PathBuf,
        /// Its length in octets.
        len: usize,
        /// [`SUN_PATH_MAX`].
        max: usize,
    },
    /// The socket's path has no file name, or one whose temporary name
    /// would be itself.
    #[error(
        "the front-end socket path {} must end in a file name, not one ending in .tmp",
        path.display()
    )]
    BadName {
        /// The path.
        path: PathBuf,
    },
    /// The socket's directory is not mode 0700.
    #[error(
        "the directory {} is mode {mode:04o}; the front-end socket needs it to be 0700",
        path.display()
    )]
    StateDirMode {
        /// The directory.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// The socket's directory is not the agent's user's.
    #[error(
        "the directory {} is owned by uid {owner}, not by the agent's uid {agent}",
        path.display()
    )]
    DirOwner {
        /// The directory.
        path: PathBuf,
        /// Its owner.
        owner: u32,
        /// The agent's uid.
        agent: u32,
    },
    /// Something other than a socket is at the socket's path.
    #[error("{} is a {kind}, not a socket; the agent does not remove it", path.display())]
    NotASocket {
        /// The path.
        path: PathBuf,
        /// What is there.
        kind: &'static str,
    },
    /// A socket at the path is served: another daemon's.
    #[error("{} is a socket something is listening on; the agent does not remove it", path.display())]
    InUse {
        /// The path.
        path: PathBuf,
    },
    /// A file operation failed.
    #[error("cannot {what} {}", path.display())]
    Io {
        /// What was being done.
        what: &'static str,
        /// The path.
        path: PathBuf,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },
    /// A TCP, TLS or WebSocket listener could not be bound.
    #[error("cannot bind the front-end listener {addr}")]
    Bind {
        /// The configured address.
        addr: std::net::SocketAddr,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },
}

/// What every connection, over every transport, shares.
pub struct Shared {
    /// The users the agent runs, each with its store and credentials:
    /// the front-end protocol serves the one, and refuses every hello
    /// while there are none or several (docs/design/multi-user-agent.md
    /// §5; bead mimid-g7qi). The daemon sets it whenever it starts or
    /// stops a user ([`Shared::add_user`], [`Shared::remove_user`]; bead
    /// mimid-vc8m.7.2).
    users: std::sync::RwLock<Vec<(Arc<Store>, Arc<Credentials>)>>,
    /// The credential checks, across users.
    pub(crate) logins: Arc<Logins>,
    /// The `instance` of every connection past its hello (decision
    /// mimid-1wgh.266).
    pub(crate) instances: std::sync::Mutex<std::collections::HashSet<String>>,
    /// The places of [`flow::MAX_CONNECTIONS`] connections past their
    /// hello over TCP, TLS and the WebSocket together (decision
    /// mimid-1wgh.334 item 4; decision mimid-1wgh.275 as amended by bead
    /// mimid-hehk.295).
    network_slots: Arc<Semaphore>,
    /// The Unix socket's own [`flow::MAX_CONNECTIONS`] places, so that
    /// no one on the network can lock its peer, the agent's own uid, out.
    socket_slots: Arc<Semaphore>,
    /// The places of [`MAX_ACTIONS`] store actions, whether their
    /// connection is open or has closed.
    action_slots: Arc<Semaphore>,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

impl Shared {
    /// What the transports share, with `logins` checking every credential
    /// presented, serving no user until [`Shared::add_user`].
    #[must_use]
    pub fn new(logins: Arc<Logins>) -> Arc<Self> {
        Arc::new(Self {
            users: std::sync::RwLock::default(),
            logins,
            instances: std::sync::Mutex::default(),
            network_slots: Arc::new(Semaphore::new(flow::MAX_CONNECTIONS)),
            socket_slots: Arc::new(Semaphore::new(flow::MAX_CONNECTIONS)),
            action_slots: Arc::new(Semaphore::new(MAX_ACTIONS)),
        })
    }

    /// The pool a connection that came as `peer` takes its place from.
    pub(crate) fn slots(&self, peer: Peer) -> Arc<Semaphore> {
        Arc::clone(match peer {
            Peer::Unix { .. } => &self.socket_slots,
            Peer::Tcp(_) | Peer::Tls(_) | Peer::WebSocket(_) => &self.network_slots,
        })
    }

    /// A place for one store action, or `None` while [`MAX_ACTIONS`] are
    /// running.
    pub(crate) fn action_slot(self: &Arc<Self>) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.action_slots).try_acquire_owned().ok()
    }

    fn users_mut(&self) -> std::sync::RwLockWriteGuard<'_, Vec<(Arc<Store>, Arc<Credentials>)>> {
        self.users
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The agent runs `store`'s user from now on, with `credentials`.
    pub fn add_user(&self, store: Arc<Store>, credentials: Arc<Credentials>) {
        self.users_mut().push((store, credentials));
    }

    /// The agent runs the user of `tenant` no longer. A connection
    /// admitted already keeps its user until that user's store closes
    /// its guards.
    pub fn remove_user(&self, tenant: &mimid_agent_core::Tenant) {
        self.users_mut()
            .retain(|(store, _)| store.tenant() != tenant);
    }

    /// The one user the agent runs, or how many it runs when that is not
    /// one.
    pub(crate) fn only_user(&self) -> Result<(Arc<Store>, Arc<Credentials>), usize> {
        match self
            .users
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_slice()
        {
            [(store, credentials)] => Ok((Arc::clone(store), Arc::clone(credentials))),
            users => Err(users.len()),
        }
    }
}

/// The bound front-end socket, until [`FrontendSocket::serve`] runs it.
pub struct FrontendSocket {
    listener: UnixListener,
    path: PathBuf,
    /// The device and inode of the socket bound, so that only it is
    /// removed.
    inode: (u64, u64),
    /// The agent's uid: the owner of the socket it made.
    uid: u32,
    shared: Arc<Shared>,
}

impl std::fmt::Debug for FrontendSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrontendSocket")
            .field("path", &self.path)
            .field("uid", &self.uid)
            .finish_non_exhaustive()
    }
}

/// Whether a peer whose uid the kernel gave as `peer` may connect to an
/// agent running as `agent`: only the same uid, and never a peer whose
/// uid could not be read.
#[must_use]
pub fn peer_allowed(peer: Option<u32>, agent: u32) -> bool {
    peer == Some(agent)
}

/// Whether the socket's directory, owned by `owner`, may hold the socket
/// an agent running as `agent` made: only the agent's own uid. The socket
/// just made is that user's, so the two must agree.
#[must_use]
fn dir_owner_allowed(owner: u32, agent: u32) -> bool {
    owner == agent
}

/// The kind of file `metadata` describes, for [`SocketError::NotASocket`].
fn kind_of(metadata: &std::fs::Metadata) -> &'static str {
    let kind = metadata.file_type();
    if kind.is_dir() {
        "directory"
    } else if kind.is_symlink() {
        "symbolic link"
    } else if kind.is_file() {
        "regular file"
    } else {
        "special file"
    }
}

/// Removes a socket at `path` that nothing answers on, and refuses any
/// other kind of file there, and a socket that is served.
fn clear(path: &Path) -> Result<(), SocketError> {
    let io = |what, source| SocketError::Io {
        what,
        path: path.to_owned(),
        source,
    };
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io("inspect", error)),
        Ok(metadata) if metadata.file_type().is_socket() => {
            // Under the state lock the default path is no other agent's;
            // a configured one may be, so a socket something answers on
            // is left alone (decision mimid-1wgh.334 item 2).
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(SocketError::InUse {
                    path: path.to_owned(),
                });
            }
            // A socket left by a daemon that was killed (note §6 item 1).
            tracing::info!(
                name: "frontend_socket_stale_removed",
                path = %path.display(),
                "a socket left at the front-end socket's path is removed"
            );
            std::fs::remove_file(path).map_err(|e| io("remove", e))
        }
        Ok(metadata) => Err(SocketError::NotASocket {
            path: path.to_owned(),
            kind: kind_of(&metadata),
        }),
    }
}

/// `path`'s length checked against [`SUN_PATH_MAX`].
fn check_length(path: &Path) -> Result<(), SocketError> {
    let len = path.as_os_str().len();
    if len >= SUN_PATH_MAX {
        return Err(SocketError::PathTooLong {
            path: path.to_owned(),
            len,
            max: SUN_PATH_MAX,
        });
    }
    Ok(())
}

/// Where the socket at `path` is bound before it is made 0600 and renamed
/// to `path`: beside it, its file stem with [`TEMP_EXTENSION`]
/// ([`TEMP_NAME`] for the default `frontend.sock`). A path with no file
/// name, or whose name already has that extension, is refused (decision
/// mimid-1wgh.334 item 2).
///
/// # Errors
///
/// [`SocketError::BadName`].
pub fn temp_path(path: &Path) -> Result<PathBuf, SocketError> {
    let bad = || SocketError::BadName {
        path: path.to_owned(),
    };
    let stem = path.file_stem().ok_or_else(bad)?;
    if path.extension().is_some_and(|e| e == TEMP_EXTENSION) {
        return Err(bad());
    }
    let mut name = stem.to_owned();
    name.push(".");
    name.push(TEMP_EXTENSION);
    Ok(path.with_file_name(name))
}

impl FrontendSocket {
    /// Binds the Unix socket at `path` (see the module documentation for
    /// the checks and their order), to serve connections with `shared`.
    /// The caller holds the state directory's lock.
    ///
    /// # Errors
    ///
    /// [`SocketError`]; nothing is left at the path on an error.
    pub fn bind(path: &Path, shared: Arc<Shared>) -> Result<Self, SocketError> {
        let path = path.to_owned();
        let temp = temp_path(&path)?;
        check_length(&path)?;
        check_length(&temp)?;
        let io = |what, path: &Path, source| SocketError::Io {
            what,
            path: path.to_owned(),
            source,
        };
        let dir = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir.to_owned(),
            _ => PathBuf::from("."),
        };
        let dir_metadata = std::fs::metadata(&dir).map_err(|e| io("inspect", &dir, e))?;
        let mode = dir_metadata.permissions().mode() & 0o7777;
        if mode != 0o700 {
            return Err(SocketError::StateDirMode { path: dir, mode });
        }
        clear(&path)?;
        clear(&temp)?;
        let listener =
            std::os::unix::net::UnixListener::bind(&temp).map_err(|e| io("bind", &temp, e))?;
        let made = (|| {
            // The agent's uid is the owner of the socket it made (decision
            // mimid-1wgh.273); the directory must be that user's.
            let agent = std::fs::symlink_metadata(&temp)
                .map_err(|e| io("inspect", &temp, e))?
                .uid();
            if !dir_owner_allowed(dir_metadata.uid(), agent) {
                return Err(SocketError::DirOwner {
                    path: dir.clone(),
                    owner: dir_metadata.uid(),
                    agent,
                });
            }
            std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| io("set the mode of", &temp, e))?;
            std::fs::rename(&temp, &path).map_err(|e| io("rename", &temp, e))?;
            let metadata = std::fs::symlink_metadata(&path).map_err(|e| io("inspect", &path, e))?;
            listener
                .set_nonblocking(true)
                .map_err(|e| io("configure", &path, e))?;
            Ok::<_, SocketError>(metadata)
        })();
        let metadata = match made {
            Ok(metadata) => metadata,
            Err(error) => {
                let _ = std::fs::remove_file(&temp);
                // Only a socket this bind put there: the rename is the
                // last step that can fail before it.
                if !matches!(error, SocketError::DirOwner { .. }) {
                    let _ = std::fs::remove_file(&path);
                }
                return Err(error);
            }
        };
        let inode = (metadata.dev(), metadata.ino());
        let listener = match UnixListener::from_std(listener) {
            Ok(listener) => listener,
            Err(error) => {
                let _ = std::fs::remove_file(&path);
                return Err(io("listen on", &path, error));
            }
        };
        Ok(Self {
            listener,
            path,
            inode,
            uid: metadata.uid(),
            shared,
        })
    }

    /// The socket's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Accepts and serves connections until `stop` is raised, then waits
    /// for the open ones to end and removes the socket.
    pub async fn serve(self, mut stop: watch::Receiver<bool>) {
        tracing::info!(
            name: "frontend_socket_listening",
            path = %self.path.display(),
            "the front-end socket is listening"
        );
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                () = stopped(&mut stop) => break,
                accepted = crate::tcp::accept_or_reap(
                    accept_connection(&self.listener),
                    &mut connections,
                    "front-end socket connection",
                ) => if let Some(stream) = accepted {
                    let uid = stream.peer_cred().ok().map(|cred| cred.uid());
                    let (read, write) = stream.into_split();
                    connections.spawn(admit(
                        Input::stream(read),
                        Output::stream(write),
                        Peer::Unix { uid, agent_uid: self.uid },
                        Arc::clone(&self.shared),
                        stop.clone(),
                    ));
                },
                // `None`: a connection ended, which ended the pause, if
                // any; accept again at once.
            }
        }
        mimid_agent_store::runner::reap_tasks(&mut connections, "front-end socket connection")
            .await;
        tracing::info!(
            name: "frontend_socket_stopped",
            path = %self.path.display(),
            "the front-end socket stopped"
        );
    }
}

/// The next connection on `listener`, counted and logged as
/// `frontend_socket_accept_failed` when the listener itself fails.
async fn accept_connection(listener: &UnixListener) -> tokio::net::UnixStream {
    crate::tcp::accept_with(
        move || {
            let listener = listener;
            async move { listener.accept().await.map(|(stream, _)| stream) }
        },
        Refusal::FrontendSocketAcceptFailed,
        log_accept_failed,
    )
    .await
}

/// `frontend_socket_accept_failed`: at most one line per window, with
/// the failures the window suppressed.
fn log_accept_failed(error: &std::io::Error, suppressed: u64) {
    tracing::warn!(
        name: "frontend_socket_accept_failed",
        error = error as &dyn std::error::Error,
        suppressed,
        "the front-end socket could not accept a connection; accepting again in a second or when \
         a connection ends"
    );
}

impl Drop for FrontendSocket {
    /// Removes the socket, if its path still names the one bound.
    fn drop(&mut self) {
        let ours = std::fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.file_type().is_socket() && (m.dev(), m.ino()) == self.inode);
        if ours && let Err(error) = std::fs::remove_file(&self.path) {
            tracing::warn!(
                name: "frontend_socket_not_removed",
                path = %self.path.display(),
                error = &error as &dyn std::error::Error,
                "the front-end socket could not be removed"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Oracle: the kernel's `SO_PEERCRED` uid against the agent's, the
    /// check a test cannot drive end to end without a second user: the
    /// same uid passes, any other and an unreadable one do not.
    #[test]
    fn only_the_agents_own_uid_is_allowed() {
        assert!(peer_allowed(Some(1000), 1000));
        assert!(!peer_allowed(Some(1001), 1000));
        assert!(!peer_allowed(Some(0), 1000), "not even root");
        assert!(!peer_allowed(None, 1000));
    }

    /// Oracle: the socket's directory must belong to the uid that owns
    /// the socket just made. A real foreign-owned directory needs a
    /// privileged test, so the comparison is tested directly.
    #[test]
    fn only_the_agents_own_uid_may_own_the_socket_directory() {
        assert!(dir_owner_allowed(1000, 1000));
        assert!(!dir_owner_allowed(1001, 1000));
        assert!(!dir_owner_allowed(0, 1000), "not even root");
    }

    /// A path of `SUN_PATH_MAX - 1` octets binds, and one of
    /// `SUN_PATH_MAX` is refused by the check before any bind (the
    /// kernel's own limit is the oracle for the first).
    #[test]
    fn the_longest_path_that_fits_binds_and_one_more_octet_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().as_os_str().len() + 1;
        assert!(
            base + 2 < SUN_PATH_MAX,
            "the temporary directory is too deep"
        );
        let fits = dir.path().join("x".repeat(SUN_PATH_MAX - 1 - base));
        assert_eq!(fits.as_os_str().len(), SUN_PATH_MAX - 1);
        check_length(&fits).unwrap();
        std::os::unix::net::UnixListener::bind(&fits).unwrap();
        let long = dir.path().join("x".repeat(SUN_PATH_MAX - base));
        match check_length(&long) {
            Err(SocketError::PathTooLong { len, max, .. }) => {
                assert_eq!((len, max), (SUN_PATH_MAX, SUN_PATH_MAX));
            }
            other => panic!("{other:?}"),
        }
    }

    /// The stale socket is bound and never listened on, as one whose
    /// daemon was killed answers: refused. A dropped listener is not: a
    /// test of this binary that spawns a process forks a copy of its
    /// descriptor, which listens until the child's exec closes it, and
    /// 332 of 5000 probes made beside four threads spawning `/bin/true`
    /// were answered (bead mimid-9kfv).
    #[test]
    fn a_socket_is_cleared_and_anything_else_refused() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s");
        let stale = tokio::net::UnixSocket::new_stream().unwrap();
        stale.bind(&socket).unwrap();
        drop(stale);
        clear(&socket).unwrap();
        assert!(!socket.exists());
        clear(&socket).unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"keep").unwrap();
        assert!(matches!(
            clear(&file),
            Err(SocketError::NotASocket {
                kind: "regular file",
                ..
            })
        ));
        let link = dir.path().join("l");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(matches!(
            clear(&link),
            Err(SocketError::NotASocket {
                kind: "symbolic link",
                ..
            })
        ));
        assert_eq!(std::fs::read(&file).unwrap(), b"keep");
    }

    /// Oracle: decision mimid-1wgh.273 names `frontend.tmp` for the
    /// default path; decision mimid-1wgh.334 item 2 the stem rule for
    /// others, and the refusal of a name that would be its own temporary.
    #[test]
    fn the_temporary_name_is_the_stem_with_tmp() {
        let dir = Path::new("/run/user/1000/mimid");
        assert_eq!(
            temp_path(&dir.join(flow::SOCKET_NAME)).unwrap(),
            dir.join(TEMP_NAME)
        );
        assert_eq!(temp_path(&dir.join("fe.sock")).unwrap(), dir.join("fe.tmp"));
        assert_eq!(temp_path(&dir.join("fe")).unwrap(), dir.join("fe.tmp"));
        for bad in ["/run/fe.tmp", "/"] {
            assert!(
                matches!(temp_path(Path::new(bad)), Err(SocketError::BadName { .. })),
                "{bad}"
            );
        }
    }

    /// A socket something listens on is another daemon's: refused, and
    /// still there afterwards.
    #[test]
    fn a_socket_in_use_is_refused_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s");
        let _live = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        assert!(matches!(clear(&socket), Err(SocketError::InUse { .. })));
        assert!(socket.exists());
    }
    /// A connection task that panics is logged when the listener drains its
    /// connections at shutdown, not silently discarded (bead
    /// mimid-hehk.140).
    #[test]
    fn a_panicked_connection_is_logged_while_draining() {
        let lines = mimid_telemetry::logging::testing::lines(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let mut connections = JoinSet::new();
                connections.spawn(async { panic!("a test connection panicked") });
                mimid_agent_store::runner::reap_tasks(&mut connections, "test connection").await;
            });
        });
        assert!(
            lines
                .iter()
                .any(|line| line["event"] == "agent_task_panicked"
                    && line["fields"]["task"] == "test connection"),
            "{lines:?}"
        );
    }
}

#[cfg(test)]
mod accept_tests {
    use super::*;

    /// The Unix socket's own accept failure keeps its event name, the
    /// refusal that rate-limits it, and the number the window suppressed
    /// (bead mimid-hehk.338).
    #[test]
    fn accept_failures_are_named_and_counted() {
        assert_eq!(
            Refusal::FrontendSocketAcceptFailed.event(),
            "frontend_socket_accept_failed"
        );
        let lines = mimid_telemetry::logging::testing::lines(|| {
            log_accept_failed(&std::io::Error::from(std::io::ErrorKind::InvalidInput), 7);
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["level"], "WARN");
        assert_eq!(lines[0]["event"], "frontend_socket_accept_failed");
        assert_eq!(lines[0]["fields"]["suppressed"], 7);
        assert!(
            lines[0]["fields"].get("peer").is_none(),
            "no peer text: {lines:?}"
        );
    }
}
