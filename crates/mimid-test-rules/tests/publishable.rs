//! Every crate that can be published packages the licence, the notice
//! and a readme, and points at the repository.
//!
//! `cargo package` takes nothing from outside a crate's own directory,
//! whatever the workspace holds and whatever `include` says, and it says
//! nothing when a licence is missing. So a crate with
//! `license = "Apache-2.0"` in its metadata and no `LICENSE` beside its
//! `src/` publishes an assertion of the licence without the licence:
//! Apache-2.0 §4(a) requires a copy of the License to reach a recipient
//! of a redistribution, and §4(d) requires the `NOTICE` file's contents
//! to travel with it. A crates.io release is a redistribution.
//!
//! Found in mimid on 2026-12-31 after the emls repository found it in
//! itself: `cargo package --list` there printed `Cargo.toml` and `src/`
//! and stopped. Here it printed `Cargo.toml` alone, for all eight
//! publishable crates. Bead mimid-039p.
//!
//! The licence and the notice are symbolic links to the workspace root's
//! copies, which `cargo package` resolves into the package as ordinary
//! files; this test reads their contents, so a link replaced by a copy
//! that then drifts fails here rather than shipping. The readme is the
//! crate's own, because it is what docs.rs and the crates.io page show.
//!
//! A crate that is not published is not checked: `publish = false` is
//! the whole of the exemption, which is also what `cargo publish`
//! itself goes by.
//!
//! Reads the workspace with std alone; offline, and nothing is built or
//! run.
//!
//! # Limitations
//!
//! - The manifest is read as text, not parsed as TOML: `publish` and
//!   `repository` are looked for as keys at the start of a line. A
//!   manifest that writes either inside an inline table, or that sets
//!   `publish` to a registry list rather than `false`, is read as
//!   publishable and checked, which fails loudly rather than quietly.
//! - It checks that the three files are packaged, not that their
//!   contents are right for the crate: an empty `README.md` passes.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// The files every publishable crate must package.
const REQUIRED: &[&str] = &["LICENSE", "NOTICE", "README.md"];

/// The two that must be the workspace root's own text, because they are
/// the licence and the notice rather than anything crate-specific.
const SHARED: &[&str] = &["LICENSE", "NOTICE"];

/// The workspace root: two levels above this crate.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the crate is at crates/<name>")
        .to_path_buf()
}

/// Whether `manifest` sets `publish = false`.
fn exempt(manifest: &str) -> bool {
    manifest
        .lines()
        .map(str::trim_end)
        .any(|line| line.starts_with("publish") && line.ends_with("false"))
}

/// Whether `manifest` sets `repository`, its own or the workspace's.
fn has_repository(manifest: &str) -> bool {
    manifest.lines().any(|line| line.starts_with("repository"))
}

/// Every crate directory under `crates/`, in name order.
fn crates(root: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(root.join("crates"))
        .expect("list crates")
        .map(|entry| entry.expect("read crate entry").path())
        .filter(|path| path.join("Cargo.toml").is_file())
        .collect();
    dirs.sort();
    dirs
}

#[test]
fn a_publishable_crate_packages_its_licence_notice_and_readme() {
    let root = root();
    let shared: Vec<String> = SHARED
        .iter()
        .map(|name| fs::read_to_string(root.join(name)).expect("the workspace root's own copy"))
        .collect();
    let mut wrong = String::new();

    for dir in crates(&root) {
        let manifest = fs::read_to_string(dir.join("Cargo.toml")).expect("read the manifest");
        if exempt(&manifest) {
            continue;
        }
        let name = dir
            .file_name()
            .expect("a crate directory")
            .to_string_lossy();

        for file in REQUIRED {
            let path = dir.join(file);
            if !path.is_file() {
                writeln!(wrong, "{name} packages no {file}").expect("write to a String");
                continue;
            }
            let Some(index) = SHARED.iter().position(|shared| shared == file) else {
                continue;
            };
            let text = fs::read_to_string(&path).expect("read the file");
            if text != shared[index] {
                writeln!(wrong, "{name}'s {file} is not the workspace root's text")
                    .expect("write to a String");
            }
        }

        if !has_repository(&manifest) {
            writeln!(
                wrong,
                "{name} sets no repository, so crates.io links nowhere"
            )
            .expect("write to a String");
        }
    }

    assert!(
        wrong.is_empty(),
        "a crate without `publish = false` is published with what `cargo package` \
         collects from its own directory, and these are missing from it:\n\n{wrong}\n\
         Link the licence and the notice to the workspace root's copies \
         (`ln -s ../../LICENSE crates/<name>/LICENSE`, the same for NOTICE), \
         write the crate its own README.md, and inherit the repository with \
         `repository.workspace = true`. Bead mimid-039p."
    );
}
