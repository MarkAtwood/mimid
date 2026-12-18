//! A reload the connection loses after `Load` and before its
//! `Subscribe` is answered (bead mimid-hehk.181): the next connection
//! loads again, runs `ChangeHook::on_reload` once for the state the
//! subscribers are shown, and wakes them. The same for a feed that
//! answers `TooOld` to every `Subscribe`, up to `MAX_RELOADS`, and for a
//! reload that did settle before the connection ended, which must not be
//! replayed.
//!
//! The peer is a fake agent over TCP, driven by the test through
//! channels, and the client is the real `Client`: `Client::connect`, its
//! reconnect task, `ChangeHook`, `StoreApi::subscribe` and
//! `StoreApi::changes_since`. Every wait is on one of those signals,
//! bounded by a timeout that fails the test (bead mimid-67e0).

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use mimid_agent_store::api::{ApiFuture, StoreApi};
use mimid_frontend::cbor::Value;
use mimid_frontend::{
    AgentHello, AgentMessage, Answer, Change, Changed, FrontEndMessage, Loaded, Op, Record,
    RecordEntry, RecordImage, RecordType, Request, TooOld, frame,
};
use mimid_frontend_client::{ChangeHook, Client, Config, LoadedKeys, Status, Transport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, broadcast, oneshot};

/// The most a bounded wait takes before its test fails.
const WAIT: Duration = Duration::from_secs(60);

const USER: &str = "mimi://a.example/u/alice";

fn text(t: &str) -> Value {
    Value::Text(t.to_owned())
}

/// An invite of number `number`, the record that tells one load's state
/// from another's.
fn invite(number: u64) -> RecordEntry {
    RecordEntry::Record(Record {
        record_type: RecordType::Invite,
        record: RecordImage::new(Value::Map(vec![
            (text("number"), Value::Uint(number)),
            (text("refused"), Value::Bool(false)),
        ]))
        .unwrap(),
        extra: Vec::new(),
    })
}

async fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

fn config(address: SocketAddr) -> Config {
    Config::over(Transport::Tcp(address), "test", "one", b"secret".to_vec())
}

/// One connection to the fake agent.
struct Conn {
    stream: TcpStream,
    reader: frame::Reader,
}

impl Conn {
    async fn accept(listener: &TcpListener) -> Self {
        let (stream, _) = tokio::time::timeout(WAIT, listener.accept())
            .await
            .expect("the client connects")
            .unwrap();
        Self {
            stream,
            reader: frame::Reader::new(),
        }
    }

    /// The next frame from the client, or `None` once it has closed.
    async fn recv(&mut self) -> Option<FrontEndMessage> {
        loop {
            if let Some(body) = self.reader.next_frame().unwrap() {
                return Some(FrontEndMessage::decode(&body).unwrap());
            }
            let mut buffer = [0u8; 4096];
            let read = tokio::time::timeout(WAIT, self.stream.read(&mut buffer))
                .await
                .expect("the client sends")
                .unwrap_or(0);
            if read == 0 {
                return None;
            }
            self.reader.push(&buffer[..read]);
        }
    }

    async fn send(&mut self, message: AgentMessage) {
        self.stream
            .write_all(&message.to_frame().unwrap())
            .await
            .unwrap();
    }

    /// The next request, answering the client's liveness `Ping` on the
    /// way: the fake is an agent that is alive.
    async fn request(&mut self) -> Request {
        loop {
            match self.recv().await {
                Some(FrontEndMessage::Request(request)) => {
                    if request.op == Op::Ping {
                        self.send(AgentMessage::Answer(Answer {
                            id: request.id,
                            result: None,
                            extra: Vec::new(),
                        }))
                        .await;
                        continue;
                    }
                    return request;
                }
                other => panic!("not a request: {other:?}"),
            }
        }
    }

    async fn hello(&mut self, boot: u8) {
        let Some(FrontEndMessage::Hello(hello)) = self.recv().await else {
            panic!("the client says hello");
        };
        self.send(AgentMessage::Hello(AgentHello {
            v: hello.v,
            boot: [boot; 16],
            user: USER.to_owned(),
            extra: Vec::new(),
        }))
        .await;
    }

    /// Answers the next `Load` with invite `number` and `seq`.
    async fn load(&mut self, number: u64, seq: u64) {
        let request = self.request().await;
        assert_eq!(request.op, Op::Load, "the client loads again");
        self.send(AgentMessage::Records(mimid_frontend::Records {
            id: request.id,
            records: vec![invite(number)],
            extra: Vec::new(),
        }))
        .await;
        self.send(AgentMessage::Loaded(Loaded {
            id: request.id,
            seq,
            extra: Vec::new(),
        }))
        .await;
    }

    /// Reads the next `Subscribe` and answers it.
    async fn subscribe(&mut self, from: u64) -> u64 {
        let request = self.request().await;
        assert_eq!(
            request.op,
            Op::Subscribe { from },
            "the client subscribes from where the load read"
        );
        self.send(AgentMessage::Answer(Answer {
            id: request.id,
            result: None,
            extra: Vec::new(),
        }))
        .await;
        request.id
    }

    /// Reads the next `Subscribe` without answering it.
    async fn subscribe_unanswered(&mut self) -> u64 {
        let request = self.request().await;
        assert!(
            matches!(request.op, Op::Subscribe { .. }),
            "not a Subscribe: {:?}",
            request.op
        );
        request.id
    }

    async fn too_old(&mut self, id: u64) {
        self.send(AgentMessage::TooOld(TooOld {
            id,
            extra: Vec::new(),
        }))
        .await;
    }

    async fn changed(&mut self, seq: u64) {
        self.send(AgentMessage::Changed(Changed {
            seq,
            change: Change::InvitePending(7),
            record: None,
            stub: None,
            extra: Vec::new(),
        }))
        .await;
    }
}

/// What the hook saw: the invites in the mirror at each `on_reload`, and
/// the keys of each load.
#[derive(Default)]
struct Seen {
    reloads: AtomicUsize,
    invites: Mutex<Vec<Vec<u64>>>,
    keys: Mutex<Vec<LoadedKeys>>,
    /// Every change `on_changes` was given.
    changes: AtomicUsize,
    changed: Notify,
    reloaded: Notify,
}

impl Seen {
    fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn count(&self) -> usize {
        self.reloads.load(Ordering::SeqCst)
    }

    fn change_count(&self) -> usize {
        self.changes.load(Ordering::SeqCst)
    }

    /// Waits until `on_changes` has seen `n` changes.
    async fn until_changes(&self, n: usize) {
        tokio::time::timeout(WAIT, async {
            loop {
                let changed = self.changed.notified();
                if self.change_count() >= n {
                    return;
                }
                changed.await;
            }
        })
        .await
        .expect("the hook sees every change");
    }

    /// Waits until `on_reload` has run `n` times.
    async fn until_reloads(&self, n: usize) {
        tokio::time::timeout(WAIT, async {
            loop {
                let reloaded = self.reloaded.notified();
                if self.count() >= n {
                    return;
                }
                reloaded.await;
            }
        })
        .await
        .expect("the hook is told of a reload");
    }

    fn invites(&self) -> Vec<Vec<u64>> {
        Self::lock(&self.invites).clone()
    }

    fn keys(&self) -> Vec<LoadedKeys> {
        Self::lock(&self.keys).clone()
    }
}

impl ChangeHook for Seen {
    fn on_changes<'a>(
        &'a self,
        _client: &'a Client,
        changes: &'a [mimid_agent_store::Change],
    ) -> ApiFuture<'a, ()> {
        self.changes.fetch_add(changes.len(), Ordering::SeqCst);
        self.changed.notify_one();
        Box::pin(std::future::ready(()))
    }

    fn on_reload<'a>(&'a self, client: &'a Client, loaded: &'a LoadedKeys) -> ApiFuture<'a, ()> {
        let invites = client
            .state()
            .invites
            .iter()
            .map(|invite| invite.number)
            .collect();
        Self::lock(&self.invites).push(invites);
        Self::lock(&self.keys).push(loaded.clone());
        self.reloads.fetch_add(1, Ordering::SeqCst);
        self.reloaded.notify_one();
        Box::pin(std::future::ready(()))
    }
}

fn hook(seen: &Arc<Seen>) -> Arc<dyn ChangeHook> {
    seen.clone()
}

async fn until_up(client: &Client) {
    let mut status = client.status();
    tokio::time::timeout(WAIT, status.wait_for(|s| matches!(s, Status::Up { .. })))
        .await
        .expect("the client is up")
        .unwrap();
}

/// The next tick for `ticks`, or the test fails.
async fn tick(what: &str, ticks: &mut broadcast::Receiver<u64>) -> u64 {
    match tokio::time::timeout(WAIT, ticks.recv()).await {
        Ok(Ok(last)) => last,
        other => panic!("no tick {what}: {other:?}"),
    }
}

/// The next tick for `ticks`, or `None` when the receiver lagged.
///
/// A lag is a wakeup, not a failure: the caller re-reads what it has not
/// applied (here, `client.last_seq()`) and asks again. A closed channel
/// and a timeout stay failures.
async fn tick_or_lagged(what: &str, ticks: &mut broadcast::Receiver<u64>) -> Option<u64> {
    match tokio::time::timeout(WAIT, ticks.recv()).await {
        Ok(Ok(last)) => Some(last),
        Ok(Err(broadcast::error::RecvError::Lagged(_))) => None,
        Ok(Err(broadcast::error::RecvError::Closed)) => panic!("tick channel closed {what}"),
        Err(_) => panic!("no tick {what}: timeout"),
    }
}

#[tokio::test]
async fn a_lagged_tick_is_a_wakeup_and_the_retained_tick_follows() {
    let (sender, mut ticks) = broadcast::channel(1);
    sender.send(1).unwrap();
    sender.send(2).unwrap();
    assert_eq!(
        tick_or_lagged("after a lag", &mut ticks).await,
        None,
        "a lagging receiver reports a wakeup, not a failure"
    );
    assert_eq!(
        tick_or_lagged("after a lag", &mut ticks).await,
        Some(2),
        "the tick the channel retained is still read"
    );
}

/// A new run of the agent, whose `Load` succeeds but whose connection
/// ends before its `Subscribe` is answered: the next connection loads
/// again, the hook sees that second state once, and the subscribers are
/// woken for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_load_whose_subscribe_is_unanswered_is_loaded_again_and_announced_once() {
    let (listener, address) = listener().await;
    let (drop_first_tx, drop_first_rx) = oneshot::channel();
    let (drop_second_tx, drop_second_rx) = oneshot::channel();
    let (second_subscribed_tx, second_subscribed_rx) = oneshot::channel();
    let (third_tx, third_rx) = oneshot::channel();
    let agent = tokio::spawn(async move {
        let mut first = Conn::accept(&listener).await;
        first.hello(1).await;
        first.load(1, 10).await;
        first.subscribe(10).await;
        let _ = drop_first_rx.await;
        drop(first);

        // The agent restarted: a new boot. The load is complete, then the
        // connection ends with the Subscribe unanswered.
        let mut second = Conn::accept(&listener).await;
        second.hello(2).await;
        second.load(2, 20).await;
        second.subscribe_unanswered().await;
        let _ = second_subscribed_tx.send(());
        let _ = drop_second_rx.await;
        drop(second);

        // The next connection must load again, not resume at 20.
        let mut third = Conn::accept(&listener).await;
        third.hello(2).await;
        third.load(3, 30).await;
        third.subscribe(30).await;
        let _ = third_tx.send(());
        std::future::pending::<()>().await;
    });

    let seen = Arc::new(Seen::default());
    let client = Client::connect(config(address), Some(hook(&seen)))
        .await
        .unwrap();
    until_up(&client).await;
    assert_eq!(seen.count(), 1, "the first load");
    assert_eq!(seen.invites(), vec![vec![1]]);
    let old_seq = client.last_seq();
    let mut ticks = client.subscribe();

    drop_first_tx.send(()).unwrap();
    second_subscribed_rx.await.unwrap();
    drop_second_tx.send(()).unwrap();
    third_rx.await.unwrap();

    let last = tick("for the reload", &mut ticks).await;
    assert!(last > old_seq, "the reload left a gap");
    assert_eq!(seen.count(), 2, "one hook for the state subscribers see");
    assert_eq!(
        seen.invites(),
        vec![vec![1], vec![3]],
        "the hook saw the fresh load, not the one whose Subscribe was lost"
    );
    assert!(seen.keys().iter().all(|keys| keys.is_whole()));
    assert_eq!(
        client
            .state()
            .invites
            .iter()
            .map(|invite| invite.number)
            .collect::<Vec<_>>(),
        vec![3]
    );
    assert!(
        client.changes_since(old_seq).is_err(),
        "a number from before the reload is too old"
    );
    assert!(
        ticks.try_recv().is_err(),
        "the reload woke the subscribers more than once"
    );
    agent.abort();
}

/// The same, for a reload that begins on `TooOld` on the same run: the
/// reconnect must load again rather than resume from the `at` the
/// interrupted reload left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_too_old_reload_whose_subscribe_is_unanswered_is_loaded_again() {
    let (listener, address) = listener().await;
    let (trigger_tx, trigger_rx) = oneshot::channel();
    let (drop_tx, drop_rx) = oneshot::channel();
    let (unanswered_tx, unanswered_rx) = oneshot::channel();
    let (again_tx, again_rx) = oneshot::channel();
    let agent = tokio::spawn(async move {
        let mut first = Conn::accept(&listener).await;
        first.hello(1).await;
        first.load(1, 10).await;
        let subscription = first.subscribe(10).await;
        let _ = trigger_rx.await;
        first.too_old(subscription).await;
        first.load(2, 11).await;
        first.subscribe_unanswered().await;
        let _ = unanswered_tx.send(());
        let _ = drop_rx.await;
        drop(first);

        // The same boot: only the owed reload may make this a Load.
        let mut second = Conn::accept(&listener).await;
        second.hello(1).await;
        second.load(3, 12).await;
        second.subscribe(12).await;
        let _ = again_tx.send(());
        std::future::pending::<()>().await;
    });

    let seen = Arc::new(Seen::default());
    let client = Client::connect(config(address), Some(hook(&seen)))
        .await
        .unwrap();
    until_up(&client).await;
    assert_eq!(seen.count(), 1);
    let old_seq = client.last_seq();
    let mut ticks = client.subscribe();

    trigger_tx.send(()).unwrap();
    unanswered_rx.await.unwrap();
    drop_tx.send(()).unwrap();
    again_rx.await.unwrap();

    tick("for the reload", &mut ticks).await;
    assert_eq!(seen.count(), 2, "one hook for the state subscribers see");
    assert_eq!(seen.invites(), vec![vec![1], vec![3]]);
    assert_eq!(
        client
            .state()
            .invites
            .iter()
            .map(|invite| invite.number)
            .collect::<Vec<_>>(),
        vec![3]
    );
    assert!(client.changes_since(old_seq).is_err());
    assert!(ticks.try_recv().is_err(), "no second wake");
    agent.abort();
}

/// `MAX_RELOADS` `TooOld` answers in a row end the connection with the
/// reload still owed: the next one loads and announces once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn too_many_too_old_answers_leave_the_reload_owed() {
    let (listener, address) = listener().await;
    let (trigger_tx, trigger_rx) = oneshot::channel();
    let (again_tx, again_rx) = oneshot::channel();
    let agent = tokio::spawn(async move {
        let mut first = Conn::accept(&listener).await;
        first.hello(1).await;
        first.load(1, 10).await;
        let subscription = first.subscribe(10).await;
        let _ = trigger_rx.await;
        first.too_old(subscription).await;
        for n in 0..mimid_frontend_client::MAX_RELOADS as u64 {
            first.load(2 + n, 11 + n).await;
            let subscribe = first.subscribe_unanswered().await;
            first.too_old(subscribe).await;
        }
        drop(first);

        // The connection was given up with the reload unsettled.
        let mut second = Conn::accept(&listener).await;
        second.hello(1).await;
        second.load(9, 20).await;
        second.subscribe(20).await;
        let _ = again_tx.send(());
        std::future::pending::<()>().await;
    });

    let seen = Arc::new(Seen::default());
    let client = Client::connect(config(address), Some(hook(&seen)))
        .await
        .unwrap();
    until_up(&client).await;
    assert_eq!(seen.count(), 1);
    let old_seq = client.last_seq();
    let mut ticks = client.subscribe();

    trigger_tx.send(()).unwrap();
    again_rx.await.unwrap();

    tick("for the reload", &mut ticks).await;
    assert_eq!(seen.count(), 2, "only the state subscribers see");
    assert_eq!(seen.invites(), vec![vec![1], vec![9]]);
    assert_eq!(
        client
            .state()
            .invites
            .iter()
            .map(|invite| invite.number)
            .collect::<Vec<_>>(),
        vec![9]
    );
    assert!(client.changes_since(old_seq).is_err());
    assert!(
        ticks.try_recv().is_err(),
        "no tick for the loads that failed"
    );
    agent.abort();
}

/// A reload that settled, hook and tick, is not replayed when the
/// connection ends: the same boot resumes the feed where it stood.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_settled_reload_is_not_replayed_on_reconnect() {
    let (listener, address) = listener().await;
    let (drop_first_tx, drop_first_rx) = oneshot::channel();
    let (drop_second_tx, drop_second_rx) = oneshot::channel();
    let (third_tx, third_rx) = oneshot::channel();
    let agent = tokio::spawn(async move {
        let mut first = Conn::accept(&listener).await;
        first.hello(1).await;
        first.load(1, 10).await;
        first.subscribe(10).await;
        let _ = drop_first_rx.await;
        drop(first);

        let mut second = Conn::accept(&listener).await;
        second.hello(2).await;
        second.load(2, 20).await;
        second.subscribe(20).await;
        let _ = drop_second_rx.await;
        drop(second);

        // The same boot, and the reload above was announced: resume.
        let mut third = Conn::accept(&listener).await;
        third.hello(2).await;
        third.subscribe(20).await;
        third.changed(21).await;
        let _ = third_tx.send(());
        std::future::pending::<()>().await;
    });

    let seen = Arc::new(Seen::default());
    let client = Client::connect(config(address), Some(hook(&seen)))
        .await
        .unwrap();
    until_up(&client).await;
    assert_eq!(seen.count(), 1);
    let mut ticks = client.subscribe();

    // The new boot's reload settles.
    drop_first_tx.send(()).unwrap();
    let reloaded = tick("for the reload", &mut ticks).await;
    assert_eq!(seen.count(), 2);
    assert_eq!(seen.invites(), vec![vec![1], vec![2]]);

    // The connection ends after that, and comes back on the same boot.
    drop_second_tx.send(()).unwrap();
    third_rx.await.unwrap();
    let changed = tick("for the change", &mut ticks).await;
    assert!(changed > reloaded, "the change after the resume");
    assert_eq!(seen.count(), 2, "the settled reload was replayed");
    assert_eq!(seen.invites(), vec![vec![1], vec![2]]);
    assert_eq!(
        client
            .state()
            .invites
            .iter()
            .map(|invite| invite.number)
            .collect::<Vec<_>>(),
        vec![2]
    );
    agent.abort();
}

/// A hook that stops in its first `on_changes` until the test lets it go,
/// then counts the reload and the changes that follow it.
struct Gated {
    seen: Arc<Seen>,
    calls: AtomicUsize,
    entered: Notify,
    release: Notify,
    continued: Notify,
}

impl Gated {
    fn new(seen: &Arc<Seen>) -> Self {
        Self {
            seen: Arc::clone(seen),
            calls: AtomicUsize::new(0),
            entered: Notify::new(),
            release: Notify::new(),
            continued: Notify::new(),
        }
    }

    async fn until_entered(&self) {
        tokio::time::timeout(WAIT, async {
            loop {
                let entered = self.entered.notified();
                if self.calls.load(Ordering::SeqCst) > 0 {
                    return;
                }
                entered.await;
            }
        })
        .await
        .expect("the hook is entered");
    }

    async fn until_continued(&self) {
        tokio::time::timeout(WAIT, async {
            loop {
                let continued = self.continued.notified();
                if self.calls.load(Ordering::SeqCst) > 1 {
                    return;
                }
                continued.await;
            }
        })
        .await
        .expect("the hook runs again after the reload");
    }
}

impl ChangeHook for Gated {
    fn on_changes<'a>(
        &'a self,
        _client: &'a Client,
        changes: &'a [mimid_agent_store::Change],
    ) -> ApiFuture<'a, ()> {
        let first = self.calls.fetch_add(1, Ordering::SeqCst) == 0;
        if first {
            self.entered.notify_one();
            // Held until the test has seen the queue overflow.
            return Box::pin(async move {
                self.release.notified().await;
                self.seen.changes.fetch_add(changes.len(), Ordering::SeqCst);
                self.seen.changed.notify_one();
            });
        }
        self.continued.notify_one();
        self.seen.changes.fetch_add(changes.len(), Ordering::SeqCst);
        self.seen.changed.notify_one();
        Box::pin(std::future::ready(()))
    }

    fn on_reload<'a>(&'a self, client: &'a Client, loaded: &'a LoadedKeys) -> ApiFuture<'a, ()> {
        let invites = client
            .state()
            .invites
            .iter()
            .map(|invite| invite.number)
            .collect();
        Seen::lock(&self.seen.invites).push(invites);
        Seen::lock(&self.seen.keys).push(loaded.clone());
        self.seen.reloads.fetch_add(1, Ordering::SeqCst);
        self.seen.reloaded.notify_one();
        Box::pin(std::future::ready(()))
    }
}

/// A hook that keeps up sees every change and no reload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_that_keeps_up_sees_every_change_without_a_reload() {
    const CHANGES: u64 = 2 * mimid_frontend_client::MAX_BATCH as u64;
    let (listener, address) = listener().await;
    let (sent_tx, sent_rx) = oneshot::channel();
    let agent = tokio::spawn(async move {
        let mut conn = Conn::accept(&listener).await;
        conn.hello(1).await;
        conn.load(1, 1).await;
        conn.subscribe(1).await;
        for seq in 2..2 + CHANGES {
            conn.changed(seq).await;
        }
        let _ = sent_tx.send(());
        std::future::pending::<()>().await;
    });

    let seen = Arc::new(Seen::default());
    let client = Client::connect(config(address), Some(hook(&seen)))
        .await
        .unwrap();
    until_up(&client).await;
    let mut ticks = client.subscribe();
    sent_rx.await.unwrap();
    seen.until_changes(CHANGES as usize).await;
    // The hook runs before the feed publishes the batch, so the changes
    // it saw and `last_seq` are not the same event. Wait for the tick
    // that publication sends rather than assume it has happened.
    tokio::time::timeout(WAIT, async {
        while client.last_seq() < CHANGES {
            // A lag is a wakeup: recheck last_seq and ask for the next
            // retained tick. Strict tick() is for tests that require a
            // particular tick.
            let _ = tick_or_lagged("for the published changes", &mut ticks).await;
        }
    })
    .await
    .expect("the feed publishes the hooked changes");

    assert_eq!(seen.change_count(), CHANGES as usize);
    assert_eq!(seen.count(), 1, "only the first load");
    assert_eq!(client.last_seq(), CHANGES);
    agent.abort();
}

/// With the change hook held, the reader's bounded queue overflows. The
/// client takes the reload path instead of keeping every frame or losing
/// one without a trace, and after the hook is released it loads again on
/// a fresh connection and goes on from there (bead mimid-hehk.298).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_hook_overflow_reloads_the_mirror_and_continues() {
    let (listener, address) = listener().await;
    let (send_rest_tx, send_rest_rx) = oneshot::channel();
    let (rest_sent_tx, rest_sent_rx) = oneshot::channel();
    let (closed_tx, closed_rx) = oneshot::channel();
    let (continued_tx, continued_rx) = oneshot::channel();
    let agent = tokio::spawn(async move {
        let mut first = Conn::accept(&listener).await;
        first.hello(1).await;
        first.load(1, 1).await;
        first.subscribe(1).await;
        first.changed(2).await;
        let _ = send_rest_rx.await;
        for seq in 3..3 + mimid_agent_store::feed::MAX_LOGGED_CHANGES as u64 + 16 {
            first.changed(seq).await;
        }
        let _ = rest_sent_tx.send(());

        // The reader stops on the frame that does not fit and ends the
        // connection; no unbounded queue, and no frame lost silently.
        assert!(
            first.recv().await.is_none(),
            "the overflowing reader ends the connection"
        );
        let _ = closed_tx.send(());

        // A live subscription cannot be replaced on its connection, so
        // the overflow is recovered on the next one, as a TooOld is.
        let mut second = Conn::accept(&listener).await;
        second.hello(1).await;
        second.load(9, 100).await;
        second.subscribe(100).await;
        second.changed(101).await;
        let _ = continued_tx.send(());
        std::future::pending::<()>().await;
    });

    let seen = Arc::new(Seen::default());
    let gated = Arc::new(Gated::new(&seen));
    let hook: Arc<dyn ChangeHook> = gated.clone();
    let client = Client::connect(config(address), Some(hook)).await.unwrap();
    until_up(&client).await;
    assert_eq!(seen.count(), 1, "the first load");
    let boot = client.boot();

    gated.until_entered().await;
    send_rest_tx.send(()).unwrap();
    rest_sent_rx.await.unwrap();
    // The reader reaches the frame past the queue's bound and stops.
    tokio::time::timeout(Duration::from_secs(10), closed_rx)
        .await
        .expect("the overflow ends the connection while the hook is held")
        .unwrap();
    assert_eq!(seen.count(), 1, "the reload waits for the hook");

    gated.release.notify_one();
    tokio::time::timeout(Duration::from_secs(10), seen.until_reloads(2))
        .await
        .expect("the overflow takes the reload path");
    tokio::time::timeout(WAIT, continued_rx)
        .await
        .expect("the agent sends a change after the reload")
        .unwrap();
    gated.until_continued().await;

    assert_eq!(seen.count(), 2, "one reload, on the same run");
    assert_eq!(client.boot(), boot, "the agent did not restart");
    assert_eq!(
        client
            .state()
            .invites
            .iter()
            .map(|invite| invite.number)
            .collect::<Vec<_>>(),
        vec![9],
        "the reload brought the state the second load sent"
    );
    agent.abort();
}
