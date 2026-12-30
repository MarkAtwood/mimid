//! Offline conformance for the Halloy config-only pack.
//!
//! Halloy has no plugin or scripting API, so there is nothing to load
//! against a stub: the suite parses the real committed `aliases.toml`
//! and `reroute.toml` with Python 3.11's `tomllib`, expands each alias
//! the way Halloy documents, and asserts the exact `MIMID` line that
//! comes out. A missing interpreter fails here rather than silently
//! skipping the only executable check of the pack.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

fn halloy_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clients/irc/halloy")
}

#[test]
fn halloy_pack_python_suite_passes() {
    let directory = halloy_dir();
    let test = directory.join("tests/test_aliases.py");
    let output = Command::new("python3")
        .arg("-B")
        .arg(&test)
        .current_dir(&directory)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "python3 is required to test the Halloy pack at {}: {error}",
                test.display()
            )
        });
    if !output.status.success() {
        panic!(
            "{} failed with {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            test.display(),
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// The pack is configuration, not code: no file a user pastes, and no
/// line the command card offers, may ask Halloy to run a program.
///
/// The README is not in this list on purpose. It says in prose that the
/// pack uses no `/exec`, which is worth saying and is not an offer to
/// run one; what it must not do is hand the reader a ready-made
/// command, and the Python suite's documentation tests hold it to that.
#[test]
fn nothing_a_user_pastes_asks_halloy_to_run_a_program() {
    for name in ["aliases.toml", "reroute.toml", "COMMANDS.md"] {
        let path = halloy_dir().join(name);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert!(!text.contains("/exec"), "{name} names /exec");
    }
}
