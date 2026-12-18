//! Offline conformance for the WeeChat Python pack.
//!
//! The Python suite loads the real `clients/irc/weechat/mimi.py` and its
//! generated table against a stub `weechat` module, so it proves the exact
//! MIMID lines and service-reply routing without WeeChat or a network.  A
//! missing interpreter fails here rather than silently skipping the only
//! executable check of the pack.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

fn weechat_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clients/irc/weechat")
}

#[test]
fn weechat_pack_python_suite_passes() {
    let directory = weechat_dir();
    let test = directory.join("tests/test_mimi.py");
    let output = Command::new("python3")
        .arg("-B")
        .arg(&test)
        .current_dir(&directory)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "python3 is required to test the WeeChat pack at {}: {error}",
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
