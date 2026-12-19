//! The shared admin command handlers.
//!
//! [`execute`] runs one parsed command through an [`AdminApi`] and
//! returns a [`CommandOutput`]: the typed answer, the exact JSON the
//! listener sent, the secret flag, and the file a `dump ... --to` wrote.
//! `mimid admin` renders that result as the CLI always has. A front end
//! uses the typed answer and the secret flag to decide what it may show
//! or store.
//!
//! The handler writes a `dump <table> --to <file>` itself, so every
//! caller gets the same rule: a new file with mode 0600 on Unix, and an
//! existing path refused, a symlink included. No handler logs the answer
//! or the command: a token, a private key, key material, and a `danger
//! sql` statement and its answer are all secrets.

use std::path::{Path, PathBuf};

use crate::{AdminApi, AdminError, AdminResponse, Answer, Command};

/// Whether a command's output may be logged or stored by a front end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Sensitivity {
    /// Ordinary operator output.
    Public,
    /// A token, a private key, key material, or a `danger sql` answer
    /// that can expose arbitrary database rows.
    Secret,
}

impl Sensitivity {
    /// Whether this is [`Sensitivity::Secret`].
    #[must_use]
    pub const fn is_secret(self) -> bool {
        matches!(self, Self::Secret)
    }
}

/// The result of one admin command.
///
/// The answer is decoded strictly into its typed form, and the original
/// JSON is kept so `mimid admin` can print the server's answer byte for
/// byte. [`is_secret`](Self::is_secret) says whether that answer is a
/// bearer token, the provider's private signing key, a table dump
/// whose rows are key material, or a `danger sql` answer that can
/// expose arbitrary database rows. `Debug` prints neither the body nor the
/// answer.
#[derive(Clone)]
pub struct CommandOutput {
    response: AdminResponse,
    /// Whether this output is secret.
    ///
    /// It is computed from [`Command::output_is_secret`] before the
    /// command runs. A front end that must not show or store a secret
    /// must call that method and refuse the command before invoking the
    /// handler, or the command's side effect happens first. Read this
    /// before logging, storing or forwarding [`body`](Self::body).
    pub secret: bool,
    written_to: Option<PathBuf>,
}

impl CommandOutput {
    /// The decoded answer.
    #[must_use]
    pub const fn answer(&self) -> &Answer {
        self.response.answer()
    }

    /// The answer exactly as the listener sent it.
    ///
    /// This may contain a bearer token, a private key or key material.
    /// Print it only where the operator asked for it, and never log it.
    #[must_use]
    pub fn body(&self) -> &str {
        self.response.body()
    }

    /// Whether this output is secret.
    ///
    /// The same flag as the public [`secret`](Self::secret) field.
    /// Check it before logging, storing or forwarding
    /// [`body`](Self::body).
    #[must_use]
    pub const fn is_secret(&self) -> bool {
        self.secret
    }

    /// The output's classification.
    #[must_use]
    pub const fn sensitivity(&self) -> Sensitivity {
        if self.secret {
            Sensitivity::Secret
        } else {
            Sensitivity::Public
        }
    }

    /// The file a `dump <table> --to <file>` wrote, if this was one.
    #[must_use]
    pub fn written_to(&self) -> Option<&Path> {
        self.written_to.as_deref()
    }

    /// Takes the original JSON body.
    ///
    /// This may contain a bearer token, a private key or key material,
    /// including for a dump that was also written to a file.
    #[must_use]
    pub fn into_body(self) -> String {
        self.response.into_body()
    }

    /// Takes the decoded answer.
    #[must_use]
    pub fn into_response(self) -> AdminResponse {
        self.response
    }

    /// What `mimid admin` prints for this result.
    ///
    /// A dump written to a file prints `written to <path>`; every other
    /// answer prints the listener's JSON unchanged.
    #[must_use]
    pub fn into_cli_text(self) -> String {
        match self.written_to {
            Some(path) => format!("written to {}", path.display()),
            None => self.response.into_body(),
        }
    }
}

impl std::fmt::Debug for CommandOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandOutput")
            .field("kind", &self.response.answer().kind_name())
            .field("secret", &self.secret)
            .field("body_bytes", &self.response.body().len())
            .field("written_to", &self.written_to)
            .finish_non_exhaustive()
    }
}

/// Classifies `answer` by the secret it carries.
#[must_use]
pub fn classify(answer: &Answer) -> Sensitivity {
    if answer.is_secret() {
        Sensitivity::Secret
    } else {
        Sensitivity::Public
    }
}

/// Runs `command` through `api`.
///
/// The secret flag is computed before the API call. A front end that
/// must not show or store a secret must check
/// [`Command::output_is_secret`] and refuse before calling `execute`:
/// this function runs the command, so its side effect has then
/// happened. The answer is decoded strictly by the API. A
/// `dump <table> --to <file>` is written as a new file with mode 0600
/// on Unix before the output is returned; an existing path is refused.
///
/// # Errors
///
/// [`AdminError`] from the API, and [`AdminError::File`] if a dump's new
/// file cannot be created.
pub async fn execute<A>(api: &A, command: &Command) -> Result<CommandOutput, AdminError>
where
    A: AdminApi + ?Sized,
{
    let command_secret = command.output_is_secret();
    let response = api.execute(command).await?;
    let answer_secret = response.answer().is_secret();
    // Fail closed if a transport ever pairs the two wrongly: either
    // side marking the output secret is enough to keep it out of logs.
    let secret = command_secret || answer_secret;
    let written_to = match command {
        Command::DumpTable { to: Some(path), .. } => {
            write_dump(path, response.body().as_bytes())?;
            Some(path.clone())
        }
        _ => None,
    };
    Ok(CommandOutput {
        response,
        secret,
        written_to,
    })
}

#[cfg(unix)]
fn write_dump(path: &Path, body: &[u8]) -> Result<(), AdminError> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    // `mode` applies only to a file this call creates: `create_new`
    // refuses an existing path or symlink, so key material cannot land
    // in a file with a wider mode or follow a link.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|source| AdminError::File {
            path: path.to_owned(),
            source,
        })?;
    file.write_all(body).map_err(|source| AdminError::File {
        path: path.to_owned(),
        source,
    })
}

#[cfg(not(unix))]
fn write_dump(path: &Path, _body: &[u8]) -> Result<(), AdminError> {
    Err(AdminError::File {
        path: path.to_owned(),
        source: std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "a key-material dump needs Unix mode 0600",
        ),
    })
}
