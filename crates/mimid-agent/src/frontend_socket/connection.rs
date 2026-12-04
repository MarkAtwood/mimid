//! One connection to the front-end socket: [`admit`] is the one place
//! this boundary authorizes (the module documentation lists its steps),
//! and then the request loop.

use std::sync::Arc;

use mimid_agent_store::credentials::Login;
use mimid_frontend::frame::{self, FrameError};
use mimid_frontend::{
    AgentHello, AgentMessage, DecodeError, ErrorCode, ErrorMessage, FrontEndMessage, Request,
    VERSION, flow,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;

use super::request::{self, Ctx};
use super::{SOCKET_SOURCE, Shared};
use crate::http::stopped;

/// Frames waiting for the writer, per connection: a front end that does
/// not read holds up its own connection's senders and nothing else.
/// INVENTED, NOT FROM SPEC.
const OUT_QUEUE: usize = 64;

/// The most octets read from the socket at once.
const READ_CHUNK: usize = 64 * 1024;

/// The front end's name in the log and in the limiter's events.
const FRONT_END: &str = "frontend-socket";

/// The frames read from a connection.
struct Input {
    read: OwnedReadHalf,
    reader: frame::Reader,
    buffer: Vec<u8>,
}

/// Why no more frames can be read.
#[derive(Debug, thiserror::Error)]
enum InputError {
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl Input {
    fn new(read: OwnedReadHalf) -> Self {
        Self {
            read,
            reader: frame::Reader::new(),
            buffer: vec![0; READ_CHUNK],
        }
    }

    /// The next frame body; `None` at the end of the stream. Cancel-safe:
    /// what was read is kept in the reader.
    async fn next(&mut self) -> Result<Option<Vec<u8>>, InputError> {
        loop {
            if let Some(body) = self.reader.next_frame()? {
                return Ok(Some(body));
            }
            let want = self.reader.wanted().min(self.buffer.len());
            let n = self.read.read(&mut self.buffer[..want]).await?;
            if n == 0 {
                return Ok(None);
            }
            self.reader.push(&self.buffer[..n]);
        }
    }
}

/// An `instance` held by a connection past its hello (decision
/// mimid-1wgh.266); dropping it frees the name.
struct Instance {
    shared: Arc<Shared>,
    name: String,
}

impl Drop for Instance {
    fn drop(&mut self) {
        self.shared
            .instances
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.name);
    }
}

/// A connection past its hello.
struct Session {
    login: Login,
    front_end: String,
    instance: Instance,
}

fn error(id: Option<u64>, code: ErrorCode, text: impl Into<String>) -> AgentMessage {
    AgentMessage::Error(ErrorMessage {
        id,
        code,
        text: Some(text.into()),
        extra: Vec::new(),
    })
}

async fn send(tx: &mpsc::Sender<AgentMessage>, message: AgentMessage) {
    // A closed channel means the writer is gone with the connection.
    let _ = tx.send(message).await;
}

/// Writes every frame sent on `rx` until all senders are gone, then
/// hands back the write half so the caller closes it when it chooses.
async fn write_frames(
    mut write: OwnedWriteHalf,
    mut rx: mpsc::Receiver<AgentMessage>,
) -> OwnedWriteHalf {
    while let Some(message) = rx.recv().await {
        match message.to_frame() {
            Ok(frame) => {
                if write.write_all(&frame).await.is_err() {
                    break;
                }
            }
            Err(error) => tracing::warn!(
                name: "frontend_frame_too_large",
                error = &error as &dyn std::error::Error,
                "a frame for the front-end socket was not sent"
            ),
        }
    }
    write
}

fn refused(reason: &'static str) {
    tracing::info!(
        name: "frontend_socket_refused",
        reason,
        "a front-end socket connection was refused"
    );
}

/// Admits a connection whose peer the kernel says is `peer` (a uid), and
/// serves it until it closes or `stop` is raised. The order of the checks
/// is the module documentation's; this is the one place they are made.
pub(super) async fn admit(
    stream: UnixStream,
    peer: Option<u32>,
    agent_uid: u32,
    permits: Arc<Semaphore>,
    shared: Arc<Shared>,
    mut stop: watch::Receiver<bool>,
) {
    if !super::peer_allowed(peer, agent_uid) {
        tracing::info!(
            name: "frontend_socket_refused",
            reason = "peer-uid",
            peer_uid = ?peer,
            "a front-end socket connection was refused"
        );
        return;
    }
    let (read, write) = stream.into_split();
    let (tx, rx) = mpsc::channel(OUT_QUEUE);
    let writer = tokio::spawn(write_frames(write, rx));
    let permit = Arc::clone(&permits).try_acquire_owned().ok();
    let mut held = None;
    match &permit {
        None => {
            refused("too-many-connections");
            send(
                &tx,
                error(
                    None,
                    ErrorCode::RateLimited,
                    format!(
                        "the agent holds {} front-end connections already",
                        flow::MAX_CONNECTIONS
                    ),
                ),
            )
            .await;
        }
        Some(_) => {
            let mut input = Input::new(read);
            // A daemon that stops does not wait out a hello, nor the
            // limiter's delay after a wrong one.
            let session = tokio::select! {
                session = hello(&mut input, &tx, &shared) => session,
                () = stopped(&mut stop) => None,
            };
            if let Some(session) = session {
                let Session {
                    login,
                    front_end,
                    instance,
                } = session;
                tracing::debug!(
                    front_end = %front_end,
                    instance = %instance.name,
                    credential = %login.name,
                    "front-end socket connection admitted"
                );
                serve(
                    input,
                    Ctx::new(
                        Arc::clone(&shared),
                        tx.clone(),
                        login,
                        front_end,
                        instance.name.clone(),
                    ),
                    stop.clone(),
                )
                .await;
                held = Some(instance);
            }
        }
    }
    // Every frame queued is written, then the instance and the
    // connection's place are given back before the socket closes: a
    // front end that sees the close may connect again at once.
    drop(tx);
    // Unless the daemon is stopping: a front end that no longer reads
    // would hold its writer, and the daemon's shutdown, for ever.
    let mut writer = writer;
    let write = tokio::select! {
        written = &mut writer => written.ok(),
        () = stopped(&mut stop) => {
            writer.abort();
            None
        }
    };
    drop(held);
    drop(permit);
    if let Some(mut write) = write {
        let _ = write.shutdown().await;
    }
}

/// Counts a failed hello credential against the socket's source and waits
/// its delay (docs/design/frontend-auth.md §7.1; decision
/// mimid-1wgh.274).
async fn hello_failed(shared: &Shared, reason: &'static str) {
    let failure = shared.credentials.limiter().failed(SOCKET_SOURCE);
    if failure.slowing_starts {
        tracing::warn!(
            name: "agent_login_slowed",
            front_end = FRONT_END,
            peer = %SOCKET_SOURCE,
            "failed logins from this source are now answered slowly"
        );
    }
    if failure.first {
        tracing::info!(
            name: "agent_login_failed",
            front_end = FRONT_END,
            peer = %SOCKET_SOURCE,
            mechanism = "hello",
            reason,
            "a front end's hello credential failed"
        );
    } else {
        tracing::debug!(reason, "a front end's hello credential failed");
    }
    if !failure.delay.is_zero() {
        tokio::time::sleep(failure.delay).await;
    }
}

/// Whether `error` is about the hello's `credential` member: missing,
/// empty, too long or not a byte string (decision mimid-1wgh.274).
fn is_credential_error(error: &DecodeError) -> bool {
    matches!(
        error,
        DecodeError::MissingMember("credential")
            | DecodeError::WrongType("credential")
            | DecodeError::BadLength {
                member: "credential",
                ..
            }
    )
}

/// Reads and checks the hello, and answers it: the session, or `None`
/// once the refusal is queued.
async fn hello(
    input: &mut Input,
    tx: &mpsc::Sender<AgentMessage>,
    shared: &Arc<Shared>,
) -> Option<Session> {
    let body = match tokio::time::timeout(flow::HELLO_TIMEOUT, input.next()).await {
        Err(_) => {
            refused("hello-timeout");
            return None;
        }
        Ok(Ok(Some(body))) => body,
        Ok(Ok(None)) => return None,
        Ok(Err(e)) => {
            refused("bad-message");
            send(tx, error(None, ErrorCode::BadMessage, e.to_string())).await;
            return None;
        }
    };
    let hello = match FrontEndMessage::decode(&body) {
        Ok(FrontEndMessage::Hello(hello)) => hello,
        Ok(FrontEndMessage::Request(Request { id, .. })) => {
            refused("bad-message");
            send(
                tx,
                error(
                    Some(id),
                    ErrorCode::BadMessage,
                    "the first frame must be FrontEndHello",
                ),
            )
            .await;
            return None;
        }
        Err(e) if matches!(e.error, DecodeError::UnknownVersion(_)) => {
            refused("unsupported-version");
            send(
                tx,
                error(
                    None,
                    ErrorCode::UnsupportedVersion,
                    format!("this agent speaks version {VERSION}"),
                ),
            )
            .await;
            return None;
        }
        Err(e) if is_credential_error(&e.error) => {
            hello_failed(shared, "no-credential").await;
            send(tx, error(None, ErrorCode::Unauthorized, "no credential")).await;
            return None;
        }
        Err(e) => {
            refused("bad-message");
            send(tx, error(e.id, ErrorCode::BadMessage, e.error.to_string())).await;
            return None;
        }
    };
    // The one credential check of this boundary (AGENTS.md security
    // table): the table every other listener checks, on the blocking
    // pool since a miss derives a key.
    let credentials = Arc::clone(&shared.credentials);
    let presented = hello.credential.clone();
    let login = tokio::task::spawn_blocking(move || credentials.check_bearer(presented.expose()))
        .await
        .ok()
        .flatten();
    let Some(login) = login else {
        hello_failed(shared, "no-such-credential").await;
        send(
            tx,
            error(None, ErrorCode::Unauthorized, "no such credential"),
        )
        .await;
        return None;
    };
    shared.credentials.limiter().succeeded(SOCKET_SOURCE);
    shared.credentials.note_used(
        login.id,
        &format!("{FRONT_END} {} {}", hello.front_end, hello.instance),
    );
    let fresh = shared
        .instances
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(hello.instance.clone());
    if !fresh {
        refused("busy");
        send(
            tx,
            error(
                None,
                ErrorCode::Busy,
                "a connection with this instance is open",
            ),
        )
        .await;
        return None;
    }
    let instance = Instance {
        shared: Arc::clone(shared),
        name: hello.instance,
    };
    send(
        tx,
        AgentMessage::Hello(AgentHello {
            v: VERSION,
            boot: shared.store.boot(),
            user: shared.store.user().to_owned(),
            extra: Vec::new(),
        }),
    )
    .await;
    Some(Session {
        login,
        front_end: hello.front_end,
        instance,
    })
}

/// Serves requests until the front end closes, sends something that is
/// no request, its hello's credential is revoked, or `stop` is raised.
async fn serve(mut input: Input, ctx: Ctx, mut stop: watch::Receiver<bool>) {
    let ctx = Arc::new(ctx);
    let mut revocations = ctx.shared.credentials.changes();
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            () = stopped(&mut stop) => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            changed = revocations.changed() => {
                if changed.is_err() || !ctx.check_revocations().await {
                    tracing::info!(
                        name: "frontend_socket_credential_revoked",
                        front_end = %ctx.front_end,
                        instance = %ctx.instance,
                        credential = %ctx.login.name,
                        "a front end's credential was revoked; its connection is closed"
                    );
                    break;
                }
            }
            frame = input.next() => {
                let body = match frame {
                    Ok(Some(body)) => body,
                    Ok(None) => break,
                    Err(e) => {
                        ctx.send(error(None, ErrorCode::BadMessage, e.to_string())).await;
                        break;
                    }
                };
                match FrontEndMessage::decode(&body) {
                    Ok(FrontEndMessage::Request(request)) => {
                        if !dispatch(&ctx, &mut tasks, request).await {
                            break;
                        }
                    }
                    Ok(FrontEndMessage::Hello(_)) => {
                        ctx.send(error(None, ErrorCode::BadMessage, "a second FrontEndHello"))
                            .await;
                        break;
                    }
                    Err(e) => {
                        ctx.send(error(e.id, ErrorCode::BadMessage, e.error.to_string()))
                            .await;
                        break;
                    }
                }
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    tracing::debug!(
        front_end = %ctx.front_end,
        instance = %ctx.instance,
        "front-end socket connection closed"
    );
}

/// Starts `request`, or refuses it: `false` if the connection is to close
/// (decision mimid-1wgh.275).
async fn dispatch(ctx: &Arc<Ctx>, tasks: &mut JoinSet<()>, request: Request) -> bool {
    let Request { id, op, .. } = request;
    let refusal = {
        let mut outstanding = ctx
            .outstanding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if outstanding.contains(&id) {
            Some((
                ErrorCode::BadMessage,
                "this id is outstanding already",
                false,
            ))
        } else if outstanding.len() >= flow::MAX_OUTSTANDING {
            Some((
                ErrorCode::RateLimited,
                "too many requests outstanding on this connection",
                true,
            ))
        } else {
            outstanding.insert(id);
            None
        }
    };
    if let Some((code, text, keep)) = refusal {
        ctx.send(error(Some(id), code, text)).await;
        return keep;
    }
    let ctx = Arc::clone(ctx);
    tasks.spawn(async move { request::run(&ctx, id, op).await });
    true
}
