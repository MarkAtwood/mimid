//! The async admin API and its loopback HTTP client.

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use crate::{
    AdminError, AdminToken, Answer,
    command::Command,
    handler::execute,
    wire::{AdminResponse, Request},
};

/// The operations a caller needs from the hub's admin API.
///
/// Implementations may be the HTTP client, a fake in a test, or a
/// transport to another process.
pub trait AdminApi {
    /// Runs `command` and returns the listener's decoded answer.
    fn execute(
        &self,
        command: &Command,
    ) -> impl Future<Output = Result<AdminResponse, AdminError>> + Send;
}

/// A no-proxy client of a hub's loopback local control listener.
pub struct AdminClient {
    addr: SocketAddr,
    token: Option<AdminToken>,
    client: reqwest::Client,
    /// No request deadline by default: `mimid admin` keeps the CLI's
    /// behaviour. A caller that needs one sets it for every request.
    timeout: Option<Duration>,
}

impl AdminClient {
    /// Builds a client for the loopback listener at `addr`, presenting
    /// `token` as a bearer token when one is given.
    ///
    /// The client has no request timeout; [`with_timeout`](Self::with_timeout)
    /// adds one.
    ///
    /// # Errors
    ///
    /// [`AdminError::NotLoopback`] when `addr` is not loopback, and
    /// [`AdminError::Http`] when the HTTP client cannot be built.
    pub fn new(addr: SocketAddr, token: Option<AdminToken>) -> Result<Self, AdminError> {
        if !addr.ip().is_loopback() {
            return Err(AdminError::NotLoopback { addr });
        }
        // No proxy: the address is loopback, and the token must not
        // leave the host (bead mimid-hehk.56).
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .map_err(|source| AdminError::Http { addr, source })?;
        Ok(Self {
            addr,
            token,
            client,
            timeout: None,
        })
    }

    /// Gives every request this client makes at most `timeout`, from
    /// connecting until the answer's body has been read. Without one, the
    /// client waits as long as the listener takes: the CLI's behaviour.
    /// The timeout is a property of this client, not of the listener.
    /// `None` leaves no deadline.
    #[must_use]
    pub fn with_timeout(mut self, timeout: impl Into<Option<Duration>>) -> Self {
        self.timeout = timeout.into();
        self
    }

    /// The listener this client calls.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn request_builder(&self, request: &Request) -> reqwest::RequestBuilder {
        let method = match request.method() {
            crate::Method::Get => reqwest::Method::GET,
            crate::Method::Post => reqwest::Method::POST,
            crate::Method::Delete => reqwest::Method::DELETE,
        };
        let builder = self
            .client
            .request(method, format!("http://{}{}", self.addr, request.path()));
        match self.timeout {
            Some(timeout) => builder.timeout(timeout),
            None => builder,
        }
    }
}

impl std::fmt::Debug for AdminClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminClient")
            .field("addr", &self.addr)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl AdminApi for AdminClient {
    async fn execute(&self, command: &Command) -> Result<AdminResponse, AdminError> {
        let request = command.request();
        let mut builder = self.request_builder(&request);
        if let Some(body) = request.body() {
            let body = body.to_json().map_err(|source| AdminError::Encode {
                command: command.name(),
                source,
            })?;
            builder = builder
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
        }
        if let Some(token) = &self.token {
            builder = builder.bearer_auth(token.expose_secret());
        }
        let http = |source| AdminError::Http {
            addr: self.addr,
            source,
        };
        let response = builder.send().await.map_err(http)?;
        let status = response.status();
        let bytes = response.bytes().await.map_err(http)?;
        if !status.is_success() {
            return Err(AdminError::Refused {
                status: status.as_u16(),
                body: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        let answer = Answer::decode(command.response_kind(), &bytes).map_err(|source| {
            let problem = serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|body| body.get("type")?.as_str().map(str::to_owned))
                .unwrap_or_default();
            AdminError::Decode {
                command: command.name(),
                status: status.as_u16(),
                problem,
                source,
            }
        })?;
        // Strict JSON is UTF-8, so a successful decode means this is
        // the exact body; the lossy spelling needs no second failure.
        let body = String::from_utf8_lossy(&bytes).into_owned();
        Ok(AdminResponse::with_status(body, answer, status.as_u16()))
    }
}

/// Runs `args` against the local control listener, as the CLI does.
///
/// The command is parsed before a listener is required, as it was
/// before this crate existed. A successful non-file answer is returned
/// as the exact JSON text. `dump <table> --to <file>` writes a new file
/// with mode 0600 on Unix and returns `written to <path>`.
///
/// # Errors
///
/// [`AdminError::Usage`] for a bad command, [`AdminError::NoListener`]
/// without `listen`, [`AdminError::NotLoopback`] for a non-loopback
/// address, [`AdminError::Http`] if the listener cannot be reached,
/// [`AdminError::Refused`] for an error answer, [`AdminError::Decode`]
/// for a malformed successful answer, and [`AdminError::File`] if a
/// dump file cannot be created.
pub async fn run(
    listen: Option<SocketAddr>,
    token: Option<AdminToken>,
    args: &[String],
) -> Result<String, AdminError> {
    let command = Command::parse(args)?;
    let addr = listen.ok_or(AdminError::NoListener)?;
    let client = AdminClient::new(addr, token)?;
    Ok(execute(&client, &command).await?.into_cli_text())
}
