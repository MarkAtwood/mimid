//! `mimid admin`: a command-line client of the local control listener
//! ([`crate::local`], bead mimid-1wgh.47.6).
//!
//! The parser, request construction and HTTP client live in
//! [`mimid_admin`], which the agent's operator commands also use. This
//! module is only the binary's bridge from its configured
//! [`LocalToken`] to the shared client. The hub's routes stay here, in
//! [`crate::local`], with their Host, Origin and token checks.

use std::net::SocketAddr;

use crate::local::LocalToken;
pub use mimid_admin::AdminError;

/// Runs the admin command `args` against the local control listener at
/// `listen`, presenting `token` if given, and returns the answer's body.
///
/// This is the CLI's entry point. [`mimid_admin::run`] owns parsing,
/// strict response decoding and `dump <table> --to <file>`.
///
/// # Errors
///
/// [`AdminError::Usage`] for an unknown command, [`AdminError::NoListener`]
/// without `listen`, [`AdminError::Http`] if the listener cannot be
/// reached, [`AdminError::Refused`] for an error answer, and
/// [`AdminError::File`] if a dump's new file cannot be written.
pub async fn run(
    listen: Option<SocketAddr>,
    token: Option<&LocalToken>,
    args: &[String],
) -> Result<String, AdminError> {
    let token = token.map(|token| mimid_admin::AdminToken::new(token.secret()));
    mimid_admin::run(listen, token, args).await
}
