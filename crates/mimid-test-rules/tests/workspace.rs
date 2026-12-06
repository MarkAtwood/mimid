//! AGENTS.md "Tests wait on events, never on clocks" over the whole
//! workspace: every `sleep` in test code carries
//! `// clock is the event: <why>` on its line, or this fails and names
//! each one by file and line.
//!
//! Reads the sources under `crates/` only; offline, and nothing is
//! built or run.

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use mimid_test_rules::{MARKER, module_file, scan, test_file_name};

/// The workspace root: two levels above this crate.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the crate is at crates/<name>")
        .to_path_buf()
}

/// Every `.rs` file under `dir`, recursively, relative to `root`, with
/// `/` separators.
fn rust_files(root: &Path, dir: &Path, into: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(root, &path, into);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let relative = path.strip_prefix(root).unwrap();
            into.push(
                relative
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/"),
            );
        }
    }
}

#[test]
fn every_sleep_in_test_code_says_the_clock_is_the_event() {
    let root = root();
    let mut crates: Vec<PathBuf> = std::fs::read_dir(root.join("crates"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.join("Cargo.toml").is_file())
        .collect();
    crates.sort();
    assert!(
        crates.len() > 10,
        "found {} crates under {root:?}",
        crates.len()
    );

    // Whole files of test code, and the rest of src/, scanned for its
    // test items; a whole file's out-of-line modules are whole files too.
    let mut whole: VecDeque<String> = VecDeque::new();
    let mut src: Vec<String> = Vec::new();
    for krate in &crates {
        let mut tests = Vec::new();
        rust_files(&root, &krate.join("tests"), &mut tests);
        whole.extend(tests);
        let mut files = Vec::new();
        rust_files(&root, &krate.join("src"), &mut files);
        for file in files {
            if test_file_name(file.rsplit('/').next().unwrap_or_default()) {
                whole.push_back(file);
            } else {
                src.push(file);
            }
        }
    }
    let read = |file: &str| std::fs::read_to_string(root.join(file)).unwrap();
    let mut findings = Vec::new();
    let mut handle = |file: &str, scanned: mimid_test_rules::Scan, whole: &mut VecDeque<String>| {
        for unmarked in scanned.unmarked {
            findings.push(format!("{file}:{}: {}", unmarked.line, unmarked.text));
        }
        for declared in scanned.test_modules {
            if let Some(found) = module_file(file, &declared)
                .into_iter()
                .find(|candidate| root.join(candidate).is_file())
            {
                whole.push_back(found);
            }
        }
    };
    let mut scanned_whole = BTreeSet::new();
    let mut files_scanned = 0usize;
    for file in &src {
        files_scanned += 1;
        let source = read(file);
        handle(file, scan(&source, false), &mut whole);
    }
    while let Some(file) = whole.pop_front() {
        if !scanned_whole.insert(file.clone()) {
            continue;
        }
        files_scanned += 1;
        let source = read(&file);
        handle(&file, scan(&source, true), &mut whole);
    }
    // A src/ file scanned for its test items and then found to be a
    // test module is reported twice; once is enough.
    findings.sort();
    findings.dedup();
    assert!(files_scanned > 100, "scanned only {files_scanned} files");
    assert!(
        findings.is_empty(),
        "{} sleep(s) in test code without `{MARKER} <why>` on the line \
         (AGENTS.md: tests wait on events, never on clocks; wait on the \
         event, or say why the clock is it):\n{}",
        findings.len(),
        findings.join("\n")
    );
}
