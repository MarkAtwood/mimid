//! The rule for the modes of the state directory and the files in it
//! (bead mimid-ed63): the agent refuses one that anyone on the machine
//! can reach, warns about one its group can reach, and opens it either
//! way when the user says the world access is meant
//! ([`WorldAccess::Allow`]).
//!
//! What the agent creates itself is 0700 or 0600 regardless; the rule
//! bites on a path that already exists, which someone chose or copied
//! there (a backup restored, a directory made under the umask).
//!
//! A token file read from the configuration is different: it is not the
//! agent's own state, and a secret manager may have given it a group.
//! [`check_token`] warns about group or world access and opens it either
//! way.
//!
//! # Limitations
//!
//! - The keys in the state directory are plaintext at rest. The mode
//!   keeps out other users of the machine, of whom a workstation has
//!   none; it does nothing against malware running as the user, a sync
//!   or backup client, or a stolen disk.
//! - The mode is checked once, when the file is opened; a later chmod is
//!   not seen.

use std::path::{Path, PathBuf};

/// Mode bits that refuse a state file or directory: any access by others.
/// For the agent on a single-user workstation or phone, where a state
/// file anyone can read is a mistake (a home directory on a shared host,
/// `/tmp`); mimid-server's store keeps the same number for its database.
pub const WORLD_ACCESS: u32 = 0o007;

/// Mode bits that only warn: access by the file's group. What a umask of
/// 022 or 002 gives a file not made by the agent, and on a single-user
/// machine nobody else is in the group (mimid-server's store keeps the
/// same number).
pub const GROUP_ACCESS: u32 = 0o070;

/// Whether a state file or directory that anyone on the machine can reach
/// is opened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum WorldAccess {
    /// Refuse it, the default.
    #[default]
    Refuse,
    /// Open it, with a warning: the user means it (mimid-agent's
    /// `allow_world_access_to_state = true`).
    Allow,
}

/// A state file or directory that anyone on the machine can reach,
/// refused under [`WorldAccess::Refuse`]. Its message starts after the
/// path, which the error that carries it puts in front
/// ([`crate::AgentError::State`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "has mode {mode:#o}, so every user of this machine can reach it, and the state directory \
     holds this account's MLS private keys and messages unencrypted; run `chmod o-rwx {}`, \
     or allow it (mimid-agent: allow_world_access_to_state = true) if that is meant",
    path.display()
)]
pub struct WorldAccessible {
    /// The file or directory.
    pub path: PathBuf,
    /// Its permission bits.
    pub mode: u32,
}

impl From<WorldAccessible> for crate::AgentError {
    fn from(refused: WorldAccessible) -> Self {
        let detail = refused.to_string();
        Self::State {
            path: refused.path,
            detail,
            source: None,
        }
    }
}

/// Checks the permission bits `mode` of the state file or directory at
/// `path`: [`WorldAccessible`] if others can reach it, unless
/// `world_access` allows it, which logs a warning
/// (`agent_state_world_access`); a warning (`agent_state_group_access`)
/// if its group can.
///
/// # Errors
///
/// [`WorldAccessible`] as above.
pub fn check(path: &Path, mode: u32, world_access: WorldAccess) -> Result<(), WorldAccessible> {
    let mode = mode & 0o777;
    if mode & WORLD_ACCESS != 0 {
        if world_access == WorldAccess::Refuse {
            return Err(WorldAccessible {
                path: path.to_owned(),
                mode,
            });
        }
        tracing::warn!(
            name: "agent_state_world_access",
            path = %path.display(),
            mode = format!("{mode:#o}"),
            "every user of this machine can reach this state file, which holds MLS private \
             keys unencrypted; opened because the configuration allows it"
        );
    } else if mode & GROUP_ACCESS != 0 {
        tracing::warn!(
            name: "agent_state_group_access",
            path = %path.display(),
            mode = format!("{mode:#o}"),
            fix = format!("chmod g-rwx {}", path.display()),
            "this state file's group can reach it, and it holds MLS private keys unencrypted; \
             opened anyway; if anyone else is in the group, remove the group's access"
        );
    }
    Ok(())
}

/// Checks the permission bits `mode` of a token file read from the
/// configuration at `path`, and warns when its group
/// (`agent_token_group_access`) or every user of the machine
/// (`agent_token_world_access`) can reach it. Unlike a state file, a token
/// is opened either way: its location is the operator's choice, and a
/// secret manager may deliberately give it a group. The warning names the
/// path and the fix; it never sees the token.
pub fn check_token(path: &Path, mode: u32) {
    let mode = mode & 0o777;
    if mode & WORLD_ACCESS != 0 {
        tracing::warn!(
            name: "agent_token_world_access",
            path = %path.display(),
            mode = format!("{mode:#o}"),
            fix = format!("chmod o-rwx {}", path.display()),
            "every user of this machine can reach this token file; read anyway; if that is not \
             meant, remove their access"
        );
    } else if mode & GROUP_ACCESS != 0 {
        tracing::warn!(
            name: "agent_token_group_access",
            path = %path.display(),
            mode = format!("{mode:#o}"),
            fix = format!("chmod g-rwx {}", path.display()),
            "this token file's group can reach it; read anyway; if anyone else is in the group, \
             remove its access"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mimid_telemetry::logging::testing::lines;

    fn path() -> PathBuf {
        PathBuf::from("/state/mimid.sqlite")
    }

    /// Group access opens, with one warning that names the file, its mode
    /// and the fix.
    #[test]
    fn group_access_opens_with_a_warning() {
        for mode in [0o640, 0o660, 0o750, 0o770, 0o100_660] {
            let captured = lines(|| check(&path(), mode, WorldAccess::Refuse).unwrap());
            assert_eq!(captured.len(), 1, "{mode:#o}: {captured:?}");
            let line = &captured[0];
            assert_eq!(line["level"], "WARN");
            assert_eq!(line["event"], "agent_state_group_access");
            assert_eq!(line["fields"]["path"], "/state/mimid.sqlite");
            assert_eq!(line["fields"]["mode"], format!("{:#o}", mode & 0o777));
            assert_eq!(line["fields"]["fix"], "chmod g-rwx /state/mimid.sqlite");
        }
    }

    /// Owner-only modes say nothing.
    #[test]
    fn owner_only_is_silent() {
        for mode in [0o600, 0o700, 0o400] {
            let captured = lines(|| check(&path(), mode, WorldAccess::Refuse).unwrap());
            assert!(captured.is_empty(), "{mode:#o}: {captured:?}");
            let captured = lines(|| check_token(&path(), mode));
            assert!(captured.is_empty(), "token {mode:#o}: {captured:?}");
        }
    }

    /// A token file opens at any mode; group and world access each warn,
    /// with the fix and never the token (bead mimid-hehk.82).
    #[test]
    fn token_access_warns_but_opens() {
        for (mode, event, fix) in [
            (
                0o640,
                "agent_token_group_access",
                "chmod g-rwx /state/token",
            ),
            (
                0o660,
                "agent_token_group_access",
                "chmod g-rwx /state/token",
            ),
            (
                0o644,
                "agent_token_world_access",
                "chmod o-rwx /state/token",
            ),
            (
                0o666,
                "agent_token_world_access",
                "chmod o-rwx /state/token",
            ),
        ] {
            let captured = lines(|| check_token(Path::new("/state/token"), mode));
            assert_eq!(captured.len(), 1, "{mode:#o}: {captured:?}");
            assert_eq!(captured[0]["level"], "WARN");
            assert_eq!(captured[0]["event"], event);
            assert_eq!(captured[0]["fields"]["path"], "/state/token");
            assert_eq!(captured[0]["fields"]["mode"], format!("{mode:#o}"));
            assert_eq!(captured[0]["fields"]["fix"], fix);
        }
    }

    /// Any access by others is refused, and the message names the path,
    /// the mode, the command that fixes it, what is at stake and the
    /// override.
    #[test]
    fn world_access_is_refused_with_the_fix() {
        for mode in [0o644, 0o604, 0o602, 0o601, 0o755, 0o777] {
            let refused = check(&path(), mode, WorldAccess::Refuse).unwrap_err();
            assert_eq!(refused.mode, mode);
            let said = refused.to_string();
            assert!(said.contains(&format!("{mode:#o}")), "{said}");
            assert!(said.contains("chmod o-rwx /state/mimid.sqlite"), "{said}");
            assert!(said.contains("private keys"), "{said}");
            assert!(
                said.contains("allow_world_access_to_state = true"),
                "{said}"
            );
        }
    }

    /// The override opens it, and says so.
    #[test]
    fn the_override_opens_world_access_with_a_warning() {
        let captured = lines(|| check(&path(), 0o644, WorldAccess::Allow).unwrap());
        assert_eq!(captured.len(), 1, "{captured:?}");
        assert_eq!(captured[0]["event"], "agent_state_world_access");
        assert_eq!(captured[0]["fields"]["mode"], "0o644");
    }
}
