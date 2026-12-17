//! Accepting TCP connections with Nagle's algorithm off (`TCP_NODELAY`;
//! bead mimid-6z9i), for the listeners that carry a front end's traffic:
//! the plain HTTP listener ([`plain`]), every TLS listener (the
//! [`crate::https`] accept loop, through [`accept`]: `[jmap] listen_tls`,
//! `[frontend] listen_tls` and `websocket`) and `[frontend] listen`.
//! mimid-agent-irc does the same for IRC.
//!
//! A front end's answers and events are small writes, often back to back;
//! with Nagle's algorithm on, the second waits until the first is
//! acknowledged, and the client may delay that ACK by about 40 ms (bead
//! mimid-1wgh.46.23 measured it on the server's end of the live stream).
//!
//! When the listener's own accept fails, out of file descriptors most
//! often, [`accept_with`] logs it through the caller's [`Refusal`] and
//! waits [`ACCEPT_ERROR_PAUSE`] before trying again, or until
//! [`accept_or_reap`] sees one of the caller's connections end, which
//! frees a descriptor. An error that is one connection's is skipped at
//! DEBUG (bead mimid-hehk.338, the server's mimid-hehk.29).
//!
//! # Limitations
//!
//! - A socket on which the option cannot be set is served anyway, with
//!   Nagle's algorithm on, and a DEBUG line says so.
//! - The CA bootstrap listener (`[tls.local-ca] bootstrap`) is left as
//!   it is: it answers one request with one certificate per connection.
//! - The pause is a fixed second, not a wake on every descriptor the
//!   process frees; a connection of the caller's ending is the event
//!   that ends it early. A descriptor freed any other way waits it out.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use axum::serve::{ListenerExt, TapIo};
use mimid_telemetry::refusals::Refusal;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

/// How long [`accept_with`] waits after the listener's own failure before
/// accepting again. INVENTED, NOT FROM SPEC: hyper's and axum's second.
/// The failure is out of file descriptors most often, and the connection
/// that met it is still queued, so accepting again at once fails again
/// at once (bead mimid-hehk.29). [`accept_or_reap`] ends the wait early
/// when one of the caller's connections ends, which frees a descriptor.
pub(crate) const ACCEPT_ERROR_PAUSE: Duration = Duration::from_secs(1);

/// `listener` for [`axum::serve()`], each connection it accepts with
/// Nagle's algorithm off. [`axum::extract::ConnectInfo`] still works on
/// it.
pub(crate) fn plain(listener: TcpListener) -> TapIo<TcpListener, fn(&mut TcpStream)> {
    listener.tap_io(no_delay as fn(&mut TcpStream))
}

/// The next connection on `listener`, with Nagle's algorithm off.
///
/// An error that is one connection's (aborted, reset or refused before
/// it was accepted) is skipped at DEBUG. Any other is the listener's own,
/// out of file descriptors (`EMFILE`, `ENFILE`) or memory most often: it
/// is counted as `refusal` and logged by `log_failure`, at most once per
/// [`Refusal`] window, and [`ACCEPT_ERROR_PAUSE`] passes before the next
/// attempt. Cancel safe: dropping the future during the pause loses no
/// connection.
pub(crate) async fn accept(
    listener: &TcpListener,
    refusal: Refusal,
    log_failure: fn(&io::Error, u64),
) -> (TcpStream, SocketAddr) {
    accept_with(
        move || {
            let listener = listener;
            async move {
                let (mut stream, peer) = listener.accept().await?;
                no_delay(&mut stream);
                Ok((stream, peer))
            }
        },
        refusal,
        log_failure,
    )
    .await
}

/// [`accept`] over an injected `next`, for a test. `next` returns the
/// next accepted connection or the listener's error; `log_failure` is
/// called with the error and the refusals suppressed since the last line
/// when the refusal's window opens.
pub(crate) async fn accept_with<T, F, Fut>(
    mut next: F,
    refusal: Refusal,
    log_failure: fn(&io::Error, u64),
) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    loop {
        match next().await {
            Ok(accepted) => return accepted,
            Err(error) if connection_error(&error) => {
                tracing::debug!(
                    error = &error as &dyn std::error::Error,
                    "a connection ended before it was accepted"
                );
            }
            Err(error) => {
                if let Some(suppressed) = refusal.count() {
                    log_failure(&error, suppressed);
                }
                // ponytail: a fixed pause, not a wake on every descriptor
                // the process frees; accept_or_reap ends it early when
                // one of the caller's own connections ends.
                tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
            }
        }
    }
}

/// Runs `accept`, which pauses after a listener failure, but ends that
/// pause when one of `connections` ends: a connection that ends frees a
/// file descriptor, so the next attempt need not wait. `None` then, and
/// the caller accepts again.
pub(crate) async fn accept_or_reap<T, F>(
    accept: F,
    connections: &mut JoinSet<()>,
    task: &'static str,
) -> Option<T>
where
    F: Future<Output = T>,
{
    tokio::select! {
        accepted = accept => Some(accepted),
        Some(joined) = connections.join_next(), if !connections.is_empty() => {
            // A connection ends: its panic is logged here rather than
            // discarded with the JoinError (bead mimid-hehk.140).
            if let Err(error) = joined {
                mimid_agent_store::runner::log_task_panic(task, &error);
            }
            None
        }
    }
}

/// Whether `error` is one connection's, not the listener's.
fn connection_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
    )
}

/// Turns Nagle's algorithm off on `stream`.
fn no_delay(stream: &mut TcpStream) {
    if let Err(error) = stream.set_nodelay(true) {
        tracing::debug!(
            error = &error as &dyn std::error::Error,
            "TCP_NODELAY could not be set"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use mimid_telemetry::logging::testing;
    use serde_json::Value;

    use super::*;

    /// Runs `future` on a paused clock with the log captured.
    fn captured<F: Future>(future: F) -> (F::Output, Vec<Value>) {
        let mut output = None;
        let lines = testing::lines(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            output = Some(runtime.block_on(async {
                tokio::time::pause();
                future.await
            }));
        });
        (output.expect("the future completed"), lines)
    }

    /// The event of the rate-limit test, which has no listener of its own.
    fn log_test_failure(error: &io::Error, suppressed: u64) {
        tracing::warn!(
            name: "test_accept_failed",
            error = error as &dyn std::error::Error,
            suppressed,
            "injected accept failure"
        );
    }

    /// The agent's end of each connection either way of accepting has
    /// Nagle's algorithm off.
    #[tokio::test]
    async fn accepted_connections_have_nagle_off() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (stream, peer) = accept(&listener, Refusal::AgentHttpsAcceptFailed, |_, _| {
            panic!("a successful accept logs no failure")
        })
        .await;
        assert_eq!(peer, client.local_addr().unwrap());
        assert!(stream.nodelay().unwrap(), "accept: TCP_NODELAY is not set");

        let mut listener = plain(listener);
        let client = TcpStream::connect(addr).await.unwrap();
        let (stream, peer) = axum::serve::Listener::accept(&mut listener).await;
        assert_eq!(peer, client.local_addr().unwrap());
        assert!(stream.nodelay().unwrap(), "plain: TCP_NODELAY is not set");
    }

    /// A connection task that panics is logged by the reap that ends the
    /// accept pause, not silently discarded (bead mimid-hehk.140).
    #[test]
    fn a_panicked_connection_is_logged() {
        let ((), lines) = captured(async {
            let mut connections: JoinSet<()> = JoinSet::new();
            connections.spawn(async { panic!("a test connection panicked") });
            assert!(
                accept_or_reap(
                    std::future::pending::<()>(),
                    &mut connections,
                    "test connection",
                )
                .await
                .is_none()
            );
        });
        assert!(
            lines
                .iter()
                .any(|line| line["event"] == "agent_task_panicked"
                    && line["fields"]["task"] == "test connection"),
            "{lines:?}"
        );
    }

    /// A connection task that panics is logged when the connections are
    /// drained at shutdown (bead mimid-hehk.140).
    #[test]
    fn a_panicked_connection_is_logged_while_draining() {
        let ((), lines) = captured(async {
            let mut connections: JoinSet<()> = JoinSet::new();
            connections.spawn(async { panic!("a test connection panicked") });
            mimid_agent_store::runner::reap_tasks(&mut connections, "test connection").await;
        });
        assert!(
            lines
                .iter()
                .any(|line| line["event"] == "agent_task_panicked"
                    && line["fields"]["task"] == "test connection"),
            "{lines:?}"
        );
    }

    /// An error that is one connection's is skipped at DEBUG at once, with
    /// no pause and no WARN (bead mimid-hehk.338).
    #[test]
    fn connection_errors_are_skipped_at_debug() {
        let mut calls = 0;
        let (accepted, lines) = captured(accept_with(
            || {
                calls += 1;
                let call = calls;
                async move {
                    match call {
                        1 => Err(io::Error::from(io::ErrorKind::ConnectionAborted)),
                        2 => Err(io::Error::from(io::ErrorKind::ConnectionReset)),
                        3 => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
                        _ => Ok(call),
                    }
                }
            },
            Refusal::AgentIrcAcceptFailed,
            |_, _| panic!("a connection error is not a listener failure"),
        ));
        assert_eq!(accepted, 4);
        let debug: Vec<&Value> = lines
            .iter()
            .filter(|line| line["level"] == "DEBUG")
            .collect();
        assert_eq!(debug.len(), 3, "{lines:?}");
        assert!(
            debug
                .iter()
                .all(|line| line["message"] == "a connection ended before it was accepted"),
            "{lines:?}"
        );
        assert!(
            !lines.iter().any(|line| line["level"] == "WARN"),
            "{lines:?}"
        );
    }

    /// A listener that keeps failing is retried once a second, not spun
    /// on, and logs one WARN however many failures the window holds
    /// (bead mimid-hehk.338).
    #[test]
    fn listener_failures_pause_and_log_one_warn_per_window() {
        let mut calls = 0;
        let mut at = Vec::new();
        let (accepted, lines) = captured(accept_with(
            || {
                calls += 1;
                assert!(calls <= 66, "the accept loop did not pause");
                at.push(tokio::time::Instant::now());
                let call = calls;
                async move {
                    if call <= 65 {
                        Err(io::Error::from(io::ErrorKind::InvalidInput))
                    } else {
                        Ok("accepted")
                    }
                }
            },
            Refusal::FrontendNetAcceptFailed,
            log_test_failure,
        ));
        assert_eq!(accepted, "accepted");
        assert_eq!(calls, 66);
        for pair in at.windows(2) {
            assert!(
                pair[1] - pair[0] >= ACCEPT_ERROR_PAUSE,
                "accept attempts {:?} apart: the loop spins",
                pair[1] - pair[0]
            );
        }
        let warns: Vec<&Value> = lines
            .iter()
            .filter(|line| line["level"] == "WARN")
            .collect();
        assert_eq!(warns.len(), 1, "{lines:?}");
        assert_eq!(warns[0]["event"], "test_accept_failed");
        assert_eq!(warns[0]["fields"]["suppressed"], 0);
        assert!(
            warns[0]["fields"].get("peer").is_none(),
            "no peer text: {warns:?}"
        );
    }

    /// A connection ending ends the pause early, so the next attempt
    /// does not wait out the second (bead mimid-hehk.338).
    #[test]
    fn a_connection_ending_ends_the_accept_pause() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            tokio::time::pause();
            let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
            let mut connections: JoinSet<()> = JoinSet::new();
            connections.spawn(async move {
                let _ = closed_rx.await;
            });
            let attempts = Arc::new(AtomicUsize::new(0));
            let accept = {
                let attempts = Arc::clone(&attempts);
                accept_with(
                    move || {
                        let attempts = Arc::clone(&attempts);
                        async move {
                            let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                            assert!(attempt <= 2, "the accept loop spun");
                            Err::<(), _>(io::Error::from(io::ErrorKind::InvalidInput))
                        }
                    },
                    Refusal::FrontendSocketAcceptFailed,
                    |_, _| {},
                )
            };
            let mut waiting = Box::pin(accept_or_reap(accept, &mut connections, "test connection"));
            tokio::select! {
                biased;
                _ = &mut waiting => panic!("the accept completed"),
                () = tokio::task::yield_now() => {}
            }
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
            closed_tx.send(()).unwrap();
            tokio::select! {
                biased;
                outcome = &mut waiting => assert!(outcome.is_none(), "a connection ended"),
                () = tokio::time::sleep(Duration::from_millis(1)) => { // clock is the event: the paused clock's deadline fails a pause that did not end.
                    panic!("the pause did not end when a connection ended")
                }
            }
        });
    }
    /// A real listener whose accept cannot succeed is retried once a
    /// second, not spun on (bead mimid-hehk.338).
    #[test]
    fn a_listener_that_cannot_accept_waits_instead_of_spinning() {
        use std::os::fd::AsFd;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            tokio::time::pause();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            rustix::net::shutdown(listener.as_fd(), rustix::net::Shutdown::Both).unwrap();
            let before = Refusal::AgentHttpsAcceptFailed.total();
            let mut accept = Box::pin(accept(
                &listener,
                Refusal::AgentHttpsAcceptFailed,
                |_, _| {},
            ));
            tokio::select! {
                biased;
                _ = &mut accept => panic!("the listener accepted a connection"),
                () = tokio::time::sleep(Duration::from_millis(2500)) => { // clock is the event: the paused clock measures the retry cadence.
                }
            }
            let attempts = Refusal::AgentHttpsAcceptFailed.total() - before;
            assert_eq!(attempts, 3, "{attempts} failed accepts in 2.5 seconds");
        });
    }
}
