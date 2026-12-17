//! A live stream client for the integration tests: serves a router on a
//! loopback port, opens `/mimid/live` with a token, and runs requests,
//! keeping the `Deliver`, `Position` and `Changed` messages that arrive
//! between answers for the test to read.
//!
//! The socket is the event: every wait is an await on the connection, so
//! nothing here sleeps. A provider that never answers hangs the test
//! rather than failing it on a loaded machine.

#![allow(
    clippy::result_large_err,
    reason = "a test reads each Error at once; it is the shape the stream answers"
)]

use std::collections::VecDeque;

use axum::Router;
use futures_util::{SinkExt, StreamExt};
use mimid_live::{
    AckResult, ClientHello, ClientMessage, ErrorMessage, OpKind, ProviderHello, ProviderMessage,
    Request, VERSION,
};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

pub use mimid_live::Op;

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// A loopback listener for routers that need to know their base URL
/// before they are built.
pub struct Listener {
    listener: tokio::net::TcpListener,
    /// `http://127.0.0.1:<port>`.
    pub base: String,
}

impl Listener {
    /// Binds a loopback port.
    pub async fn bind() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        Self { listener, base }
    }

    /// Serves `app` on the port until the test ends; the base URL.
    pub fn serve(self, app: Router) -> String {
        let Self { listener, base } = self;
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        base
    }
}

/// One open, authenticated connection.
pub struct Live {
    socket: Socket,
    next_id: u64,
    /// Messages that arrived while a request waited for its answer.
    pushed: VecDeque<ProviderMessage>,
    /// What the provider said in its hello.
    pub hello: ProviderHello,
}

/// The `ws` URL of the stream at `base`.
pub fn url(base: &str) -> String {
    format!("{}{}", base.replacen("http", "ws", 1), mimid_live::PATH)
}

impl Live {
    /// Opens the stream at `base` with `token`, or the `Error` the
    /// provider answered the hello with.
    pub async fn try_open(base: &str, token: &str) -> Result<Self, ErrorMessage> {
        // The agent's limits (mimid-agent-core's stream): the default
        // tungstenite frame cap is only 16 MiB, which would close a
        // FetchAsset answer that maxMessageBytes allows.
        let mut config = WebSocketConfig::default();
        config.max_message_size = Some(mimid_live::MAX_MESSAGE_BYTES);
        config.max_frame_size = Some(mimid_live::MAX_MESSAGE_BYTES);
        let (mut socket, _) =
            tokio_tungstenite::connect_async_with_config(url(base), Some(config), false)
                .await
                .unwrap();
        let hello = ClientMessage::Hello(ClientHello {
            versions: vec![VERSION],
            token: token.to_owned(),
            keepalive: None,
            extra: Vec::new(),
        });
        socket
            .send(Message::Binary(hello.encode().into()))
            .await
            .unwrap();
        match receive(&mut socket, None).await {
            Some(ProviderMessage::Hello(hello)) => Ok(Self {
                socket,
                next_id: 1,
                pushed: VecDeque::new(),
                hello,
            }),
            Some(ProviderMessage::Error(error)) => Err(error),
            other => panic!("no ProviderHello: {other:?}"),
        }
    }

    /// Opens the stream at `base` with `token`.
    pub async fn open(base: &str, token: &str) -> Self {
        match Self::try_open(base, token).await {
            Ok(live) => live,
            Err(error) => panic!("hello refused: {error:?}"),
        }
    }

    /// Sends `op` and waits for its `Ack` or `Error`.
    pub async fn call(&mut self, op: Op) -> Result<AckResult, ErrorMessage> {
        let id = self.next_id;
        self.next_id += 1;
        let kind = op.kind();
        let request = ClientMessage::Request(Request {
            v: VERSION,
            id,
            op,
            extra: Vec::new(),
        });
        self.socket
            .send(Message::Binary(request.encode().into()))
            .await
            .unwrap();
        loop {
            match receive(&mut self.socket, Some(kind)).await {
                Some(ProviderMessage::Ack(ack)) if ack.id == id => return Ok(ack.result),
                Some(ProviderMessage::Error(error)) if error.id == Some(id) => return Err(error),
                Some(other @ ProviderMessage::Error(_)) => {
                    panic!("an Error for no request: {other:?}")
                }
                Some(other) => self.pushed.push_back(other),
                None => panic!("the provider closed the stream during a request"),
            }
        }
    }

    /// [`Live::call`], which must succeed.
    pub async fn ok(&mut self, op: Op) -> AckResult {
        let kind = op.kind();
        match self.call(op).await {
            Ok(result) => result,
            Err(error) => panic!("{kind:?} refused: {error:?}"),
        }
    }

    /// [`Live::call`], which must fail; the `Error`.
    pub async fn refused(&mut self, op: Op) -> ErrorMessage {
        let kind = op.kind();
        match self.call(op).await {
            Ok(result) => panic!("{kind:?} answered {result:?}"),
            Err(error) => error,
        }
    }

    /// The next message that is not an answer: one kept while a request
    /// waited, or the next to arrive. `None` once the provider closed.
    pub async fn next_pushed(&mut self) -> Option<ProviderMessage> {
        if let Some(message) = self.pushed.pop_front() {
            return Some(message);
        }
        receive(&mut self.socket, None).await
    }

    /// Subscribes from `since` and gathers the `Deliver`s up to its `Ack`:
    /// their Message ids and FanoutMessage bytes, and the state the `Ack`
    /// gives.
    pub async fn subscribe(&mut self, since: Option<&str>) -> (Vec<(String, Vec<u8>)>, String) {
        self.subscribe_with(since.map(str::to_owned), None).await
    }

    /// [`Live::subscribe`] with `after` (Chat id to the last Message id
    /// the client has in it; findings log F12).
    pub async fn subscribe_with(
        &mut self,
        since: Option<String>,
        after: Option<std::collections::BTreeMap<String, String>>,
    ) -> (Vec<(String, Vec<u8>)>, String) {
        let state = match self
            .ok(Op::Subscribe {
                since,
                after,
                from_now: None,
            })
            .await
        {
            AckResult::Subscribe { state } => state,
            other => panic!("{other:?}"),
        };
        let mut delivered = Vec::new();
        for message in std::mem::take(&mut self.pushed) {
            match message {
                ProviderMessage::Deliver(deliver) => {
                    delivered.push((deliver.message_id, deliver.fanout));
                }
                other => self.pushed.push_back(other),
            }
        }
        (delivered, state)
    }

    /// The `Deliver`s that arrive until the next `Position`, and that
    /// position.
    pub async fn deliveries(&mut self) -> (Vec<(String, Vec<u8>)>, String) {
        let mut delivered = Vec::new();
        loop {
            match self.next_pushed().await {
                Some(ProviderMessage::Deliver(deliver)) => {
                    delivered.push((deliver.message_id, deliver.fanout));
                }
                Some(ProviderMessage::Position(position)) => return (delivered, position.state),
                Some(ProviderMessage::Changed(_)) => {}
                other => panic!("expected Deliver or Position, got {other:?}"),
            }
        }
    }

    /// Waits for a `Changed` naming `kind`, passing over anything else.
    pub async fn changed(&mut self, kind: &str) {
        loop {
            match self.next_pushed().await {
                Some(ProviderMessage::Changed(changed))
                    if changed.types.iter().any(|t| t == kind) =>
                {
                    return;
                }
                Some(_) => {}
                None => panic!("closed before Changed {kind}"),
            }
        }
    }

    /// Waits until `Changed`s naming each of `kinds` have arrived, in one
    /// notice or several, passing over anything else.
    pub async fn changed_all(&mut self, kinds: &[&str]) {
        let mut missing: Vec<&str> = kinds.to_vec();
        while !missing.is_empty() {
            match self.next_pushed().await {
                Some(ProviderMessage::Changed(changed)) => {
                    missing.retain(|kind| !changed.types.iter().any(|t| t == kind));
                }
                Some(_) => {}
                None => panic!("closed before Changed {missing:?}"),
            }
        }
    }

    /// Whether the provider closed the connection: the next frame is a
    /// close (after any `Error` without an id, which is returned).
    pub async fn closed(&mut self) -> Option<ErrorMessage> {
        let mut last = None;
        loop {
            match receive(&mut self.socket, None).await {
                None => return last,
                Some(ProviderMessage::Error(error)) if error.id.is_none() => last = Some(error),
                Some(_) => {}
            }
        }
    }
}

/// The next message, decoding an `Ack` as `kind`; `None` once the
/// provider closed.
async fn receive(socket: &mut Socket, kind: Option<OpKind>) -> Option<ProviderMessage> {
    loop {
        match socket.next().await {
            None | Some(Ok(Message::Close(_))) | Some(Err(_)) => return None,
            Some(Ok(Message::Binary(bytes))) => {
                return Some(ProviderMessage::decode(&bytes, |_| kind).unwrap());
            }
            Some(Ok(_)) => {}
        }
    }
}
