//! Offline conformance for the HexChat Python pack.
//!
//! The Python suite copies the real `clients/irc/hexchat/mimi.py` and
//! the root `verbs.json` into a temporary fake addons directory, loads
//! the script against a stub `hexchat` module, and asserts the exact
//! lines it sends and the context it prints replies to. A missing
//! interpreter fails here rather than silently skipping the only
//! executable check of the pack.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

fn hexchat_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clients/irc/hexchat")
}

#[test]
fn hexchat_pack_python_suite_passes() {
    let directory = hexchat_dir();
    let test = directory.join("tests/test_mimi.py");
    let output = Command::new("python3")
        .arg("-B")
        .arg(&test)
        .current_dir(&directory)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "python3 is required to test the HexChat pack at {}: {error}",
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

/// HexChat autoloads every `.py` in its addons directory, so the pack
/// installs exactly one of them. A generated table as a second module
/// would be run as a second addon.
#[test]
fn the_pack_installs_one_python_file_and_a_json_table() {
    let directory = hexchat_dir();
    let scripts: Vec<String> = std::fs::read_dir(&directory)
        .unwrap_or_else(|error| panic!("{}: {error}", directory.display()))
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".py"))
        .collect();
    assert_eq!(scripts, ["mimi.py"], "{}", directory.display());
    let readme = std::fs::read_to_string(directory.join("README.md"))
        .expect("the HexChat README is committed");
    assert!(
        readme.contains("mimi_verbs.json"),
        "the README must say what the table installs as"
    );
}
