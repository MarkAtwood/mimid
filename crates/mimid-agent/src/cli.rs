//! `mimid-agent <config> app-password ...`: the app passwords, managed
//! from the command line (docs/design/frontend-auth.md §3.6; bead
//! mimid-e13m.2). INVENTED, NOT FROM SPEC.
//!
//! | Command | Does |
//! |---|---|
//! | `app-password list` | lists every credential: name, kind, made, last used, revoked |
//! | `app-password add <name>` | makes an app password and prints it, once |
//! | `app-password revoke <name>` | revokes it: a running daemon closes its sessions within [`crate::CREDENTIAL_RECHECK`] |
//! | `app-password rotate-token` | writes a new `agent-token` file; a running daemon closes the old token's sessions |
//! | `setup tls` | with `[tls] source = "tailscale"`, explains that the names go into public Certificate Transparency logs and asks before the agent may use `tailscale cert` (decision A6) |
//! | `setup ca` | with `[tls] source = "local-ca"`: the authority's SHA-256 fingerprint and where a device fetches it (docs/design/frontend-auth.md §6.6) |
//! | `setup <client> <device>` | asks the `setup tls` question if it is due, makes an app password named `<device>`, and prints what the IRC client needs, with a terminal QR code of the `ircs://` URL for Goguma (docs/design/frontend-auth.md §6.1, §6.2); the password never goes into the QR code |
//!
//! The commands open `<state_dir>/mimid.sqlite` themselves, so they work
//! whether or not the daemon runs; a running daemon notices the change
//! through SQLite's `PRAGMA data_version`.
//!
//! # Limitations
//!
//! - After `rotate-token`, attachment links stay valid until the daemon
//!   restarts: the running daemon keeps the link key it made from the old
//!   token at start.

use std::io::{BufRead, Write};
use std::os::unix::fs::DirBuilderExt;

use mimid_agent_store::credentials::{CredentialError, Credentials, describe};

use crate::config::Config;
use crate::tls::{TlsSource, consent_question, has_consent, record_consent};
use crate::token::{LocalToken, TokenError};

/// Why a command failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CliError {
    /// The arguments are not a command.
    #[error(
        "usage: mimid-agent <config.toml> app-password list | add <name> | revoke <name> | rotate-token"
    )]
    Usage,
    /// A command that acts on the configured user, with no user in the
    /// configuration: the agent runs every user of its table
    /// (docs/design/multi-user-agent.md §5), and each user's app
    /// passwords are managed through that user's logins (the system Chat,
    /// `*mimid`), or the operator's `users password` ([`crate::users`]).
    #[error(
        "this configuration names no user_uri: the agent runs every user of its users \
         table, so app passwords are each user's, managed by the user (the JMAP system \
         Chat or IRC's *mimid), or by the operator with users password <name>"
    )]
    NoConfiguredUser,
    /// The arguments are not a `setup` command.
    #[error(
        "usage: mimid-agent <config.toml> setup tls | setup ca | setup <goguma|weechat|irssi|hexchat|halloy|thelounge|generic> <device name>"
    )]
    SetupUsage,
    /// The credential table refused or failed.
    #[error(transparent)]
    Credentials(#[from] CredentialError),
    /// The database's user could not be had.
    #[error(transparent)]
    Agent(#[from] mimid_agent_core::AgentError),
    /// The token file could not be written.
    #[error("the agent token")]
    Token(#[from] TokenError),
    /// The output could not be written.
    #[error("writing the output")]
    Output(#[from] std::io::Error),
    /// The local certificate authority could not be read or made
    /// (`setup ca`).
    #[error(transparent)]
    Tls(#[from] crate::tls::TlsError),
    /// No runtime could be started for a write that waits for the
    /// database's write gate.
    #[error("starting a runtime for the command")]
    Runtime(#[source] std::io::Error),
}

/// Runs `future`, a step of a command that waits for the database's
/// write gate without blocking a runtime (`mimid_agent_core::write_gate`),
/// to its end from this synchronous code: on the program's runtime, from
/// the thread of the blocking pool `main` runs the command on, or on a
/// runtime of its own where there is none (a test).
///
/// # Errors
///
/// [`CliError::Runtime`] if a runtime of its own cannot be started.
///
/// # Panics
///
/// On a thread that runs async tasks, as `Handle::block_on` does: the
/// commands are run from `spawn_blocking`.
fn finish<F: std::future::Future>(future: F) -> Result<F::Output, CliError> {
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => Ok(runtime.block_on(future)),
        Err(_) => Ok(tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(CliError::Runtime)?
            .block_on(future)),
    }
}

/// The credential table of `config`'s agent, opened as the CLI opens it:
/// the user's, whose row is made from the configuration as the daemon
/// makes it if this runs before the daemon's first start
/// (`mimid_agent_core::users::single_user_at`; bead mimid-vc8m.3).
///
/// # Errors
///
/// [`CliError::Agent`] if the database's user cannot be had (another
/// user's database, an old one, an unreadable `token_file`), and
/// [`CliError::Credentials`].
pub fn open_credentials(config: &Config) -> Result<Credentials, CliError> {
    if config.serves_table() {
        return Err(CliError::NoConfiguredUser);
    }
    let path = config.state_dir.join(mimid_agent_core::DATABASE_FILE);
    let live_token = crate::daemon::read_server_token(&config.token_file)
        .map_err(|e| CliError::Agent(mimid_agent_core::AgentError::Invalid(e.to_string())))?;
    let user = mimid_agent_core::users::single_user_at(&path, &config.user_uri, &live_token)?;
    Ok(Credentials::open(&path, &user)?)
}

/// Runs `app-password <args>` for `config`, writing to `out`.
///
/// # Errors
///
/// [`CliError`].
pub fn app_password(config: &Config, args: &[String], out: &mut dyn Write) -> Result<(), CliError> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["list"] => {
            let credentials = open_credentials(config)?;
            let listed = credentials.list();
            if listed.is_empty() {
                writeln!(
                    out,
                    "no app passwords yet; the agent token, the operator's, is no user's and not listed"
                )?;
            }
            for info in listed {
                writeln!(out, "{}", describe(&info))?;
            }
        }
        ["add", name] => {
            let credentials = open_credentials(config)?;
            let (info, password) = finish(credentials.add(name, "cli"))??;
            writeln!(out, "App password {:?} made. It is shown once:", info.name)?;
            writeln!(out)?;
            writeln!(out, "    {}", password.shown())?;
            writeln!(out)?;
            writeln!(
                out,
                "Any front end takes it as the password; case, spaces and hyphens do not matter,"
            )?;
            writeln!(out, "except with SCRAM, which needs it exactly as shown.")?;
        }
        ["revoke", name] => {
            let credentials = open_credentials(config)?;
            let info = finish(credentials.revoke(name, "cli"))??;
            writeln!(
                out,
                "Revoked {:?}; a running agent closes its sessions within a few seconds.",
                info.name
            )?;
        }
        ["rotate-token"] => {
            // The operator's token, no user's: the checks of the whole
            // database, whatever its users.
            let logins = if config.serves_table() {
                std::sync::Arc::new(mimid_agent_store::credentials::Logins::open(
                    &config.state_dir.join(mimid_agent_core::DATABASE_FILE),
                )?)
            } else {
                std::sync::Arc::clone(open_credentials(config)?.logins())
            };
            let token = LocalToken::replace(&config.state_dir)?;
            logins.set_operator_token(token.as_bytes())?;
            writeln!(
                out,
                "Wrote a new {}; a running agent closes the old token's sessions within a few seconds.",
                config.state_dir.join(crate::token::TOKEN_FILE).display()
            )?;
        }
        _ => return Err(CliError::Usage),
    }
    Ok(())
}

/// The IRC clients `setup` knows (docs/design/frontend-auth.md §6.2), and
/// `generic`.
pub const SETUP_CLIENTS: [&str; 7] = [
    "goguma",
    "weechat",
    "irssi",
    "hexchat",
    "halloy",
    "thelounge",
    "generic",
];

/// The local part of `mimi://<domain>/u/<local>`: the username and nick
/// setup suggests (§3.5).
fn local_part(user_uri: &str) -> &str {
    user_uri.rsplit('/').next().unwrap_or("user")
}

/// Asks `question` on `out` and reads one line from `input`: whether the
/// answer is `y` or `yes`, in any case.
fn ask(question: &str, input: &mut dyn BufRead, out: &mut dyn Write) -> Result<bool, CliError> {
    write!(out, "{question}")?;
    out.flush()?;
    let mut answer = String::new();
    input.read_line(&mut answer)?;
    let answer = answer.trim().to_ascii_lowercase();
    Ok(answer == "y" || answer == "yes")
}

/// Decision A6: with `[tls] source = "tailscale"`, asks before the agent
/// may use `tailscale cert`, unless the user agreed for these names
/// already, and records a yes. Returns whether the agent may.
fn tailscale_consent(
    config: &Config,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<bool, CliError> {
    let Some(tls) = &config.tls else {
        return Ok(true);
    };
    if tls.source != TlsSource::Tailscale || has_consent(&config.state_dir, &tls.names) {
        return Ok(true);
    }
    if ask(&consent_question(&tls.names), input, out)? {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&config.state_dir)?;
        record_consent(&config.state_dir, &tls.names)?;
        writeln!(
            out,
            "Recorded. The agent will ask tailscaled for the certificate at its next start."
        )?;
        Ok(true)
    } else {
        writeln!(
            out,
            "Not using tailscale cert. Set [tls] source = \"files\" with your own certificate, \
             or run setup tls again."
        )?;
        Ok(false)
    }
}

/// Runs `setup <words>` for `config`: `setup tls` asks the question of
/// decision A6 if it is due; `setup <client> <device>` asks it too, then
/// makes an app password named `<device>` and prints what `<client>`
/// needs, with a QR code where a phone's camera can use one (§6).
///
/// # Errors
///
/// [`CliError`].
pub fn setup(
    config: &Config,
    words: &[String],
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["tls"] => setup_tls(config, input, out),
        ["ca"] => setup_ca(config, out),
        [client, device] if SETUP_CLIENTS.contains(client) => {
            if !tailscale_consent(config, input, out)? {
                return Ok(());
            }
            let Some(irc) = &config.irc else {
                writeln!(
                    out,
                    "IRC is off: add an [irc] table to the configuration first."
                )?;
                return Ok(());
            };
            let credentials = open_credentials(config)?;
            let (info, password) = finish(credentials.add(device, "setup"))??;
            let nick = local_part(&config.user_uri);
            let (host, port, tls) = match irc.listen_tls {
                Some(addr) => (
                    config
                        .tls
                        .as_ref()
                        .and_then(|t| t.names.first().cloned())
                        .unwrap_or_else(|| addr.ip().to_string()),
                    addr.port(),
                    true,
                ),
                None => (irc.listen.ip().to_string(), irc.listen.port(), false),
            };
            let password = password.shown();
            writeln!(out, "App password {:?} made. It is shown once.", info.name)?;
            writeln!(out)?;
            // docs/design/frontend-auth.md §4.6: with identity on, a
            // matched node needs no password at all, so say so rather
            // than let the user wonder why the field may be left empty.
            if config.tailnet.identity {
                writeln!(
                    out,
                    "Tailnet identity is on ([tailnet]). From a tailnet node this agent \
                     recognises, the password may be left empty: the node is the login. \
                     Keep this password for anywhere else, and off the tailnet it is what \
                     works."
                )?;
                writeln!(out)?;
            }
            if !tls {
                writeln!(
                    out,
                    "Note: there is no TLS listener ([irc] listen_tls), so only clients on this \
                     machine can connect, without TLS."
                )?;
                writeln!(out)?;
            }
            let scheme = if tls { "ircs" } else { "irc" };
            let tls_word = if tls { "on" } else { "off" };
            match *client {
                "goguma" => {
                    writeln!(out, "  Goguma")?;
                    writeln!(out, "    Server     {host}:{port}")?;
                    writeln!(out, "    Nickname   {nick}")?;
                    writeln!(out, "    Password   {password}")?;
                    if tls {
                        let url = format!("{scheme}://{nick}@{host}:{port}");
                        writeln!(out)?;
                        writeln!(
                            out,
                            "  Scan with the phone's camera to open Goguma with the server and"
                        )?;
                        writeln!(out, "  nickname filled in; then type the password.")?;
                        writeln!(out)?;
                        write!(out, "{}", qr_text(&url))?;
                        writeln!(out, "  {url}")?;
                    }
                }
                "weechat" => {
                    let tls_flag = if tls { " -tls" } else { "" };
                    writeln!(out, "  WeeChat")?;
                    writeln!(
                        out,
                        "    /server add mimid {host}/{port}{tls_flag} -sasl_mechanism=plain \
                         -sasl_username={nick} -sasl_password={password}"
                    )?;
                    writeln!(out, "    /connect mimid")?;
                }
                "irssi" => {
                    let tls_flag = if tls { " -tls" } else { "" };
                    writeln!(out, "  irssi")?;
                    writeln!(
                        out,
                        "    /network add -sasl_mechanism PLAIN -sasl_username {nick} \
                         -sasl_password {password} mimid"
                    )?;
                    writeln!(
                        out,
                        "    /server add{tls_flag} -network mimid {host} {port}"
                    )?;
                    writeln!(out, "    /connect mimid")?;
                }
                "hexchat" => {
                    writeln!(out, "  HexChat: Network List, Add, then Edit:")?;
                    writeln!(out, "    Servers           {host}/{port}")?;
                    writeln!(out, "    Use SSL           {tls_word}")?;
                    writeln!(out, "    Nick name         {nick}")?;
                    writeln!(
                        out,
                        "    Login method      SASL (username + password), or Server password"
                    )?;
                    writeln!(out, "    User name         {nick}")?;
                    writeln!(out, "    Password          {password}")?;
                }
                "halloy" => {
                    writeln!(out, "  Halloy: add to config.toml")?;
                    writeln!(out, "    [servers.mimid]")?;
                    writeln!(out, "    nickname = \"{nick}\"")?;
                    writeln!(out, "    server = \"{host}\"")?;
                    writeln!(out, "    port = {port}")?;
                    writeln!(out, "    use_tls = {tls}")?;
                    writeln!(out, "    [servers.mimid.sasl.plain]")?;
                    writeln!(out, "    username = \"{nick}\"")?;
                    writeln!(out, "    password = \"{password}\"")?;
                }
                "thelounge" => {
                    writeln!(out, "  The Lounge: Connect, then")?;
                    writeln!(out, "    Server            {host}")?;
                    writeln!(out, "    Port              {port}")?;
                    writeln!(out, "    Use secure connection (TLS)  {tls_word}")?;
                    writeln!(out, "    Nick              {nick}")?;
                    writeln!(out, "    Authentication    SASL PLAIN, username {nick}")?;
                    writeln!(out, "    Password          {password}")?;
                }
                _ => {
                    writeln!(out, "  Any IRC client")?;
                    writeln!(out, "    Server     {host}")?;
                    writeln!(out, "    Port       {port}, TLS {tls_word}")?;
                    writeln!(out, "    Nick       {nick}")?;
                    writeln!(
                        out,
                        "    Login      SASL PLAIN or SCRAM-SHA-256 with username {nick}, or the server password (PASS)"
                    )?;
                    writeln!(out, "    Password   {password}")?;
                }
            }
            writeln!(out)?;
            writeln!(
                out,
                "Revoke it with: mimid-agent <config> app-password revoke {}",
                info.name
            )?;
            Ok(())
        }
        _ => Err(CliError::SetupUsage),
    }
}

/// `setup ca` (docs/design/frontend-auth.md §6.6): the local
/// authority's fingerprint, and where a device fetches it. The
/// fingerprint is the only thing that tells a user the page they open is
/// their own agent's, so it is printed here and shown there.
fn setup_ca(config: &Config, out: &mut dyn Write) -> Result<(), CliError> {
    let Some(tls) = config
        .tls
        .as_ref()
        .filter(|t| t.source == TlsSource::LocalCa)
    else {
        writeln!(out, "Nothing to show: [tls] source is not \"local-ca\".")?;
        return Ok(());
    };
    // Reads what the daemon made, or makes it, so the fingerprint is the
    // one a device will be offered whether or not the daemon has run.
    let ca = crate::local_ca::ensure(&config.state_dir, &tls.names)?;
    writeln!(out, "The agent's own certificate authority")?;
    writeln!(out)?;
    writeln!(out, "  Covers      {}", tls.names.join(", "))?;
    writeln!(out, "  Fingerprint {}", ca.fingerprint())?;
    writeln!(out)?;
    let bootstrap = tls.local_ca.as_ref().and_then(|local| local.bootstrap);
    match (config.jmap.listen_tls, bootstrap) {
        (_, Some(addr)) => {
            writeln!(
                out,
                "  Open http://{addr}{} on each device and follow the page.",
                crate::local_ca::CA_PATH
            )?;
        }
        (Some(addr), None) => {
            let host = tls
                .names
                .first()
                .map_or_else(|| addr.ip().to_string(), std::clone::Clone::clone);
            writeln!(
                out,
                "  Open https://{host}:{}{} on each device and follow the page.",
                addr.port(),
                crate::local_ca::CA_PATH
            )?;
            writeln!(out)?;
            writeln!(
                out,
                "  A device that does not trust the authority yet cannot open that\n                   page over TLS. Set [tls.local-ca] bootstrap to an address to serve\n                   the same page in the clear, or copy {} across by hand.",
                config
                    .state_dir
                    .join(crate::local_ca::CA_CERT_FILE)
                    .display()
            )?;
        }
        (None, None) => {
            writeln!(
                out,
                "  No listener serves the page: set [jmap] listen_tls, or\n                   [tls.local-ca] bootstrap, or copy {} across by hand.",
                config
                    .state_dir
                    .join(crate::local_ca::CA_CERT_FILE)
                    .display()
            )?;
        }
    }
    writeln!(out)?;
    writeln!(
        out,
        "Compare the fingerprint above with the one the page shows before trusting it."
    )?;
    Ok(())
}

/// `setup tls`: with `[tls] source = "tailscale"`, asks the user's
/// consent to `tailscale cert` for the `[tls] names` (decision A6), unless
/// they agreed for these names already; with any other source there is
/// nothing to ask.
fn setup_tls(
    config: &Config,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let Some(tls) = config
        .tls
        .as_ref()
        .filter(|t| t.source == TlsSource::Tailscale)
    else {
        writeln!(out, "Nothing to ask: [tls] source is not \"tailscale\".")?;
        return Ok(());
    };
    if has_consent(&config.state_dir, &tls.names) {
        writeln!(out, "Already agreed for these names.")?;
        return Ok(());
    }
    tailscale_consent(config, input, out)?;
    Ok(())
}

/// `text` as a QR code in terminal characters: two rows a line, with the
/// quiet zone, for a terminal with a dark background: the light modules
/// are drawn as blocks and the dark ones left as background, as
/// `qrencode -t UTF8` does.
///
/// # Limitations
///
/// - On a terminal with a light background the code shows inverted; most
///   phone cameras still read it.
#[must_use]
pub fn qr_text(text: &str) -> String {
    match qrcode::QrCode::new(text.as_bytes()) {
        Ok(code) => {
            code.render::<qrcode::render::unicode::Dense1x2>()
                .dark_color(qrcode::render::unicode::Dense1x2::Light)
                .light_color(qrcode::render::unicode::Dense1x2::Dark)
                .quiet_zone(true)
                .build()
                + "\n"
        }
        Err(_) => String::new(),
    }
}
