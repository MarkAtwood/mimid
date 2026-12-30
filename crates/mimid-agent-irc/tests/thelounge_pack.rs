//! Offline conformance for The Lounge plugin.
//!
//! The Node suite copies the package exactly as its `files` list names
//! it into a temporary directory, loads that copy, and asserts the
//! lines the plugin runs and the ones it refuses. A missing Node fails
//! here rather than silently skipping the only executable check of the
//! plugin.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

fn thelounge_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clients/irc/thelounge")
}

#[test]
fn thelounge_pack_node_suite_passes() {
    let directory = thelounge_dir();
    let test = directory.join("test/mimi.test.js");
    let output = Command::new("node")
        .arg("--test")
        .arg(&test)
        .current_dir(&directory)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "node is required to test The Lounge plugin at {}: {error}",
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

/// The packaged table is the generated one, byte for byte.
///
/// `clients/irc/thelounge/verbs.json` is a copy rather than a link
/// because npm packs files, not links; the generator writes both and
/// `client_packs.rs` holds them equal. This test is the second half of
/// that: the manifest's `files` list has to carry the copy, or an
/// installed plugin cannot load.
#[test]
fn the_installable_package_carries_the_table() {
    let directory = thelounge_dir();
    let manifest = std::fs::read_to_string(directory.join("package.json"))
        .expect("the package manifest is committed");
    let manifest: serde_json::Value =
        serde_json::from_str(&manifest).expect("the package manifest is JSON");
    let files: Vec<&str> = manifest["files"]
        .as_array()
        .expect("files is a list")
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    assert!(files.contains(&"verbs.json"), "{files:?}");
    assert!(files.contains(&"index.js"), "{files:?}");
    assert_eq!(manifest["main"], "index.js");
    assert_eq!(manifest["license"], "Apache-2.0");
    let keywords: Vec<&str> = manifest["keywords"]
        .as_array()
        .expect("keywords is a list")
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    // The Lounge finds a plugin by this keyword; without it `thelounge
    // install` does not recognise the package.
    assert!(keywords.contains(&"thelounge-plugin"), "{keywords:?}");
    for name in &files {
        let path = directory.join(name);
        assert!(path.is_file(), "{} is listed but missing", path.display());
    }
}
