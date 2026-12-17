//! The local bearer token: what a JMAP client presents to the daemon.
//!
//! [`LocalToken::load_or_create`] makes it on first start, 32 octets of the
//! OS RNG as unpadded base64url in [`TOKEN_FILE`] under the state
//! directory, and reads it on later starts. The token is written and synced
//! in a temporary sibling, then published by an atomic create-once hard
//! link, so a reader sees no token file or a complete one, never an empty or
//! partial one. An empty file left by an interrupted creation in an older
//! version is replaced on the next load. The file is created with mode
//! 0600 (never chmod-ed afterwards, so it is never readable by others, even
//! briefly); a client running as the same user reads it there. An existing
//! file whose group or others can reach is read with a warning
//! (bead mimid-hehk.82).

use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use subtle::ConstantTimeEq;

/// The token file's name in the state directory.
pub const TOKEN_FILE: &str = "agent-token";

/// Random octets in a token.
pub const TOKEN_OCTETS: usize = 32;

/// The token's length as unpadded base64url.
const TOKEN_LEN: usize = (TOKEN_OCTETS * 4).div_ceil(3);

/// The temporary sibling a new token is written to before it is published
/// as [`TOKEN_FILE`]. A crash can leave it behind; the next load removes or
/// replaces it.
const TEMPORARY_FILE: &str = "agent-token.tmp";

/// The local bearer token. Its `Debug` output is redacted.
#[derive(Clone)]
pub struct LocalToken(String);

impl std::fmt::Debug for LocalToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalToken(..)")
    }
}

impl LocalToken {
    /// The token in `<state_dir>/agent-token`, made if the file does not
    /// exist. `state_dir` is created with mode 0700 if missing. An empty
    /// file, which an older version's interrupted creation could leave, is
    /// replaced through a temporary file; any other malformed content is
    /// refused.
    ///
    /// Creators are serialized by an exclusive lock on `state_dir`, so two
    /// processes starting together both return the one token that was
    /// published first.
    ///
    /// # Errors
    ///
    /// [`TokenError::Io`] if the directory or file cannot be made or read,
    /// [`TokenError::Random`] if the OS RNG fails, and
    /// [`TokenError::Malformed`] if the file holds something other than a
    /// token this function made.
    pub fn load_or_create(state_dir: &Path) -> Result<Self, TokenError> {
        let path = state_dir.join(TOKEN_FILE);
        let io = |source| TokenError::Io {
            path: path.clone(),
            source,
        };
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(state_dir)
            .map_err(|source| TokenError::Io {
                path: state_dir.to_owned(),
                source,
            })?;

        // A token made by this version is published whole. An empty file is
        // what an interrupted creation by an older version leaves; every
        // other malformed content is still refused.
        if let Some(text) = read_token_file(&path).map_err(&io)?
            && !text.is_empty()
        {
            let _ = std::fs::remove_file(state_dir.join(TEMPORARY_FILE));
            return Self::parse(text.trim()).ok_or(TokenError::Malformed(path));
        }

        // Serialize creators through the state directory's own inode, so
        // there is no lock file to go stale when a creator crashes. The
        // lock belongs to the open file description, so it also excludes
        // two creators in one process.
        // ponytail: the agent's state lock already requires a local
        // filesystem with working flock (mimid_agent_core::lock); this
        // needs no more than that.
        let directory = std::fs::File::open(state_dir).map_err(|source| TokenError::Io {
            path: state_dir.to_owned(),
            source,
        })?;
        directory.lock().map_err(|source| TokenError::Io {
            path: state_dir.to_owned(),
            source,
        })?;

        // Another creator may have published while this one waited.
        let existing = read_token_file(&path).map_err(&io)?;
        if let Some(text) = &existing
            && !text.is_empty()
        {
            let _ = std::fs::remove_file(state_dir.join(TEMPORARY_FILE));
            return Self::parse(text.trim()).ok_or_else(|| TokenError::Malformed(path.clone()));
        }

        let (temporary, token) = Self::write_temporary(state_dir)?;
        if existing.is_some() {
            // The empty file is a crash remnant. The temporary file is
            // already complete, so one rename replaces it atomically.
            std::fs::rename(&temporary, &path).map_err(&io)?;
        } else {
            // The create-once publish: a hard link fails rather than
            // replacing a token another writer published first.
            match std::fs::hard_link(&temporary, &path) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    let _ = std::fs::remove_file(&temporary);
                    let text = read_token_file(&path).map_err(&io)?;
                    return match text {
                        Some(text) if !text.is_empty() => Self::parse(text.trim())
                            .ok_or_else(|| TokenError::Malformed(path.clone())),
                        _ => Err(TokenError::Io {
                            path,
                            source: error,
                        }),
                    };
                }
                Err(error) => return Err(io(error)),
            }
        }
        let synced = directory.sync_all().map_err(|source| TokenError::Io {
            path: state_dir.to_owned(),
            source,
        });
        if existing.is_none() {
            let _ = std::fs::remove_file(&temporary);
        }
        synced?;
        Ok(token)
    }

    /// Writes a fresh token to a temporary sibling of mode 0600 and syncs
    /// it, returning its path and the token. Nothing at [`TOKEN_FILE`] is
    /// touched until the caller publishes the temporary file.
    fn write_temporary(state_dir: &Path) -> Result<(PathBuf, Self), TokenError> {
        let temporary = state_dir.join(TEMPORARY_FILE);
        let io = |source| TokenError::Io {
            path: temporary.clone(),
            source,
        };
        let mut octets = [0u8; TOKEN_OCTETS];
        getrandom::fill(&mut octets).map_err(|_| TokenError::Random)?;
        let token = URL_SAFE_NO_PAD.encode(octets);
        // A previous attempt can have left any state here, including a
        // complete token that was never published. It is not this token.
        match std::fs::remove_file(&temporary) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(io(error)),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(io)?;
        file.write_all(token.as_bytes()).map_err(io)?;
        file.sync_all().map_err(io)?;
        Ok((temporary, Self(token)))
    }

    /// Writes a new token to `<state_dir>/agent-token` in place of the old
    /// one (`app-password rotate-token`): written to a temporary file of
    /// mode 0600 beside it, then renamed over it, so a reader sees the old
    /// token or the new one, never part of one.
    ///
    /// # Errors
    ///
    /// [`TokenError::Io`] and [`TokenError::Random`].
    pub fn replace(state_dir: &Path) -> Result<Self, TokenError> {
        let path = state_dir.join(TOKEN_FILE);
        let temporary = state_dir.join(format!("{TOKEN_FILE}.new"));
        let io = |source| TokenError::Io {
            path: path.clone(),
            source,
        };
        let mut octets = [0u8; TOKEN_OCTETS];
        getrandom::fill(&mut octets).map_err(|_| TokenError::Random)?;
        let token = URL_SAFE_NO_PAD.encode(octets);
        let _ = std::fs::remove_file(&temporary);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(io)?;
        file.write_all(token.as_bytes()).map_err(io)?;
        file.sync_all().map_err(io)?;
        std::fs::rename(&temporary, &path).map_err(io)?;
        Ok(Self(token))
    }

    /// `text` as a token, if it is one this module made.
    fn parse(text: &str) -> Option<Self> {
        (text.len() == TOKEN_LEN
            && URL_SAFE_NO_PAD
                .decode(text)
                .is_ok_and(|octets| octets.len() == TOKEN_OCTETS))
        .then(|| Self(text.to_owned()))
    }

    /// The key attachment links are made with
    /// (mimid_agent_store::links): HMAC-SHA256 under the token of
    /// `"mimid-attachment-link-key-v1"`, so a new token revokes every
    /// link, and a link shows nothing of the token.
    #[must_use]
    pub fn link_key(&self) -> [u8; 32] {
        use hmac::{Hmac, KeyInit, Mac};
        let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(self.0.as_bytes())
            .unwrap_or_else(|_| unreachable!("HMAC takes a key of any length"));
        mac.update(b"mimid-attachment-link-key-v1");
        mac.finalize().into_bytes().into()
    }

    /// The token's octets, for the credential table
    /// (`mimid_agent_store::credentials`, which keeps only its verifier).
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Whether `presented` is this token, compared in constant time (a
    /// length mismatch shows only that the length differs).
    pub fn matches(&self, presented: &[u8]) -> bool {
        self.0.as_bytes().ct_eq(presented).into()
    }
}

/// The token file's text, or `None` when there is no file. An existing
/// file whose group or every user can reach is read with a warning
/// (`mimid_agent_core::file_mode::check_token`), never refused for its
/// mode.
fn read_token_file(path: &Path) -> std::io::Result<Option<String>> {
    match OpenOptions::new().read(true).open(path) {
        Ok(file) => read_open_token(path, file).map(Some),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// A token file named by the configuration, read whole. Its mode is
/// warned about before its contents are read (bead mimid-hehk.82).
pub(crate) fn read_configured_token(path: &Path) -> std::io::Result<String> {
    let file = OpenOptions::new().read(true).open(path)?;
    read_open_token(path, file)
}

/// The text of an open token file, after its mode's warning.
fn read_open_token(path: &Path, mut file: std::fs::File) -> std::io::Result<String> {
    let mode = file.metadata()?.permissions().mode();
    mimid_agent_core::file_mode::check_token(path, mode);
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(text)
}

/// Why the local token could not be had.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TokenError {
    /// The state directory or token file could not be made or read.
    #[error("{}", path.display())]
    Io {
        /// The path concerned.
        path: PathBuf,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The OS RNG failed.
    #[error("the OS random number generator failed")]
    Random,
    /// The token file does not hold a token.
    #[error("{} does not hold an agent token", .0.display())]
    Malformed(PathBuf),
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::*;

    /// The state directory for the child of a process test.
    const CHILD_STATE: &str = "MIMID_HEHK84_TOKEN_CHILD_STATE";
    /// The file whose existence starts that child.
    const CHILD_GATE: &str = "MIMID_HEHK84_TOKEN_CHILD_GATE";
    /// Where the child writes the token it got.
    const CHILD_OUT: &str = "MIMID_HEHK84_TOKEN_CHILD_OUT";

    /// One child of [`two_processes_cannot_both_create_a_token`]. It is a
    /// test so the ordinary test run also checks that it does nothing
    /// without the environment its parent sets.
    #[test]
    fn token_creator_child() {
        let (Some(state), Some(gate), Some(out)) = (
            std::env::var_os(CHILD_STATE),
            std::env::var_os(CHILD_GATE),
            std::env::var_os(CHILD_OUT),
        ) else {
            return;
        };
        // The gate is the event, not a guessed delay: the parent creates it
        // once every child is running. The deadline turns a stuck child
        // into a failure instead of a hung suite.
        let deadline = Instant::now() + Duration::from_secs(30);
        while !Path::new(&gate).exists() {
            assert!(Instant::now() < deadline, "the start gate never opened");
            std::thread::yield_now();
        }
        let token = LocalToken::load_or_create(Path::new(&state)).unwrap();
        std::fs::write(Path::new(&out), token.as_bytes()).unwrap();
    }

    /// Waits for `child`, failing rather than hanging when it does not
    /// finish.
    fn wait_for_child(child: &mut std::process::Child, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    assert!(status.success(), "{what}: {status}");
                    return;
                }
                Ok(None) if Instant::now() < deadline => std::thread::yield_now(),
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("{what} did not finish");
                }
                Err(error) => panic!("{what}: {error}"),
            }
        }
    }

    /// Runs `count` independent processes, all released together against
    /// `state`, and returns the token each one got.
    fn tokens_from_processes(state: &Path, scratch: &Path, tag: &str, count: usize) -> Vec<String> {
        let gate = scratch.join(format!("{tag}.go"));
        let mut children = Vec::new();
        for n in 0..count {
            let out = scratch.join(format!("{tag}-{n}.token"));
            let child = Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("token::tests::token_creator_child")
                .arg("--test-threads=1")
                .env(CHILD_STATE, state)
                .env(CHILD_GATE, &gate)
                .env(CHILD_OUT, &out)
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap();
            children.push((child, out));
        }
        std::fs::write(&gate, b"go").unwrap();
        children
            .into_iter()
            .map(|(mut child, out)| {
                wait_for_child(&mut child, "the token child");
                std::fs::read_to_string(out).unwrap()
            })
            .collect()
    }

    #[test]
    fn the_token_file_is_created_0600_and_reused() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let first = LocalToken::load_or_create(&state).unwrap();
        let path = state.join(TOKEN_FILE);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = std::fs::metadata(&state).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.len(), TOKEN_LEN);
        assert_eq!(URL_SAFE_NO_PAD.decode(&text).unwrap().len(), TOKEN_OCTETS);
        assert!(first.matches(text.as_bytes()));

        let second = LocalToken::load_or_create(&state).unwrap();
        assert!(second.matches(text.as_bytes()));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);

        // A token from another state directory is another token.
        let other = LocalToken::load_or_create(&dir.path().join("other")).unwrap();
        assert!(!other.matches(text.as_bytes()));
    }

    #[test]
    fn an_existing_token_file_with_group_or_world_access_warns() {
        use mimid_telemetry::logging::testing::lines;

        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let first = LocalToken::load_or_create(&state).unwrap();
        let path = state.join(TOKEN_FILE);
        let text = std::fs::read_to_string(&path).unwrap();
        for (mode, event) in [
            (0o600, None),
            (0o640, Some("agent_token_group_access")),
            (0o644, Some("agent_token_world_access")),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let captured = lines(|| {
                let again = LocalToken::load_or_create(&state).unwrap();
                assert!(again.matches(text.as_bytes()));
                assert!(first.matches(text.as_bytes()));
            });
            match event {
                None => assert!(captured.is_empty(), "{mode:#o}: {captured:?}"),
                Some(event) => {
                    assert_eq!(captured.len(), 1, "{mode:#o}: {captured:?}");
                    assert_eq!(captured[0]["level"], "WARN");
                    assert_eq!(captured[0]["event"], event);
                    assert_eq!(captured[0]["fields"]["path"], path.display().to_string());
                    assert_eq!(captured[0]["fields"]["mode"], format!("{mode:#o}"));
                }
            }
        }
    }

    #[test]
    fn an_empty_token_file_is_replaced_on_load() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        let path = state.join(TOKEN_FILE);
        // The old create-then-fill order left this behind when the process
        // died, or the RNG failed, between the two steps.
        std::fs::write(&path, b"").unwrap();

        let token = LocalToken::load_or_create(&state).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.len(), TOKEN_LEN, "a complete token, not an empty file");
        assert!(token.matches(text.as_bytes()));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the recovered token is private");
        assert!(
            LocalToken::load_or_create(&state)
                .unwrap()
                .matches(text.as_bytes())
        );
    }

    #[test]
    fn a_leftover_temporary_file_does_not_block_creation() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        let temporary = state.join("agent-token.tmp");
        // A crash after writing part of the temporary file.
        std::fs::write(&temporary, b"partial").unwrap();
        assert!(!state.join(TOKEN_FILE).exists());

        let token = LocalToken::load_or_create(&state).unwrap();
        let text = std::fs::read_to_string(state.join(TOKEN_FILE)).unwrap();
        assert_eq!(text.len(), TOKEN_LEN);
        assert!(token.matches(text.as_bytes()));
        assert!(!temporary.exists(), "the stale temporary file is gone");
    }

    /// Oracle: a token is created once. Two processes may both find no
    /// token, or both find the empty file an interrupted old creation left,
    /// but they must both end up with the one token the winner published,
    /// never one each and never an empty file.
    #[test]
    fn two_processes_cannot_both_create_a_token() {
        let dir = tempfile::tempdir().unwrap();

        // Both processes take the recovery path. The old code refused the
        // empty file in each of them; an unsafe recovery could let both
        // replace it.
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::write(state.join(TOKEN_FILE), b"").unwrap();
        let recovered = tokens_from_processes(&state, dir.path(), "recover", 4);
        for token in &recovered[1..] {
            assert_eq!(token, &recovered[0], "one token for every process");
        }
        assert_eq!(recovered[0].len(), TOKEN_LEN);
        assert_eq!(
            std::fs::read_to_string(state.join(TOKEN_FILE)).unwrap(),
            recovered[0],
            "the published token is the one every process returned"
        );

        // The ordinary first-start race: no token file at all.
        let fresh = dir.path().join("fresh");
        std::fs::create_dir(&fresh).unwrap();
        let made = tokens_from_processes(&fresh, dir.path(), "fresh", 4);
        for token in &made[1..] {
            assert_eq!(token, &made[0], "one token for every process");
        }
        assert_eq!(made[0].len(), TOKEN_LEN);
        assert_eq!(
            std::fs::read_to_string(fresh.join(TOKEN_FILE)).unwrap(),
            made[0],
            "the published token is the one every process returned"
        );
    }

    #[test]
    fn matching_is_exact() {
        let dir = tempfile::tempdir().unwrap();
        let token = LocalToken::load_or_create(dir.path()).unwrap();
        let text = token.0.clone();
        assert!(token.matches(text.as_bytes()));
        assert!(!token.matches(b""));
        assert!(!token.matches(&text.as_bytes()[1..]));
        assert!(!token.matches(format!("{text}x").as_bytes()));
        let mut flipped = text.into_bytes();
        flipped[0] ^= 1;
        assert!(!token.matches(&flipped));
    }

    #[test]
    fn a_malformed_token_file_is_refused_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(TOKEN_FILE);
        std::fs::write(&path, "short").unwrap();
        assert!(matches!(
            LocalToken::load_or_create(dir.path()),
            Err(TokenError::Malformed(_))
        ));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "short");
    }

    #[test]
    fn debug_output_hides_the_token() {
        let dir = tempfile::tempdir().unwrap();
        let token = LocalToken::load_or_create(dir.path()).unwrap();
        assert_eq!(format!("{token:?}"), "LocalToken(..)");
    }
}
