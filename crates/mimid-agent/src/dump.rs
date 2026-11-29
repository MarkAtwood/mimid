//! `mimid-agent <config> dump ...`: the agent's own database read out,
//! which [`mimid_agent_store::dump`] does. Only where the files are is
//! here, since the configuration says it and the store does not read a
//! configuration (bead mimid-1wgh.172.1).

use std::io::Write;

use crate::config::Config;

/// Runs `dump <args>` for `config`, writing to `out`.
///
/// # Errors
///
/// [`mimid_agent_store::dump::DumpError`].
pub fn dump(
    config: &Config,
    args: &[String],
    out: &mut dyn Write,
) -> Result<(), mimid_agent_store::dump::DumpError> {
    mimid_agent_store::dump::dump(
        &config.state_dir.join(mimid_agent_core::DATABASE_FILE),
        &config.state_dir.join(crate::daemon::BLOBS_DIR),
        args,
        out,
    )
}
