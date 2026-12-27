//! `mimid-agent <config> danger ...`: writing anything in this agent's
//! own database, which [`mimid_agent_store::edit`] does (bead
//! mimid-1wgh.172.2).
//!
//! Where the files are is what this adds, as [`crate::dump`] does for
//! the read half: the configuration says it and the store reads no
//! configuration.

use std::io::Write;

use crate::config::Config;

/// Runs `danger <args>` for `config`, writing to `out`.
///
/// # Errors
///
/// Those of [`mimid_agent_store::edit::edit`], which this is the
/// configuration's half of: it adds no failure of its own, and the
/// state directory, blob directory and world-access rule it passes are
/// the configuration's.
pub fn danger(
    config: &Config,
    args: &[String],
    out: &mut dyn Write,
) -> Result<(), mimid_agent_store::edit::EditError> {
    mimid_agent_store::edit::edit(
        &config.state_dir,
        &config.state_dir.join(crate::daemon::BLOBS_DIR),
        config.world_access(),
        args,
        out,
    )
}
