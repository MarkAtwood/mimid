//! The rules no compiler checks, over the whole workspace:
//! AGENTS.md's "Tests wait on events, never on clocks" (bead
//! mimid-67e0), and mimid-telemetry's event-identity policy (bead
//! mimid-hehk.207): a `sleep` in test code carries
//! `// clock is the event: <why>` on its line; an INFO, WARN or ERROR
//! event has a `name:`, and a DEBUG or TRACE event has none unless it is
//! one of the named sweeps. Each failure names its file and line.
//!
//! Reads the sources under `crates/` only; offline, and nothing is
//! built or run.

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, VecDeque};
use std::path::Path;
use std::sync::OnceLock;

use mimid_test_rules::{MARKER, NAMED_DEBUG_SWEEPS, module_file, scan, test_file_name};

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

/// What the workspace's sources break.
#[derive(Default)]
struct Report {
    /// Sleeps in test code without a marker and a reason.
    sleeps: Vec<String>,
    /// Events outside test code that break the identity policy.
    events: Vec<String>,
}

/// The one scan both tests read.
fn report() -> &'static Report {
    static REPORT: OnceLock<Report> = OnceLock::new();
    REPORT.get_or_init(|| check(&mimid_test_rules::workspace_root()))
}

/// Scans the workspace once, as `sleep_test` always did: whole files of
/// test code, and the rest of `src/` for its test items. Events are
/// collected from `src/`, then dropped for any file found to be test
/// code as a whole (a test module of a test file is one too).
fn check(root: &Path) -> Report {
    // Already in path order, from the workspace's own members.
    let crates = mimid_test_rules::member_crates();
    assert!(
        crates.len() > 10,
        "found {} crates under {root:?}",
        crates.len()
    );

    let mut whole: VecDeque<String> = VecDeque::new();
    let mut src: Vec<String> = Vec::new();
    for krate in &crates {
        let mut tests = Vec::new();
        rust_files(root, &krate.join("tests"), &mut tests);
        whole.extend(tests);
        let mut files = Vec::new();
        rust_files(root, &krate.join("src"), &mut files);
        for file in files {
            if test_file_name(file.rsplit('/').next().unwrap_or_default()) {
                whole.push_back(file);
            } else {
                src.push(file);
            }
        }
    }
    let read = |file: &str| std::fs::read_to_string(root.join(file)).unwrap();
    let mut report = Report::default();
    let mut test_files: BTreeSet<String> = whole.iter().cloned().collect();
    let mut src_events: Vec<(String, String)> = Vec::new();
    let mut note_modules =
        |file: &str, scanned: &mimid_test_rules::Scan, whole: &mut VecDeque<String>| {
            for declared in &scanned.test_modules {
                if let Some(found) = module_file(file, declared)
                    .into_iter()
                    .find(|candidate| root.join(candidate).is_file())
                {
                    test_files.insert(found.clone());
                    whole.push_back(found);
                }
            }
        };
    let mut files_scanned = 0usize;
    for file in &src {
        files_scanned += 1;
        let source = read(file);
        let scanned = scan(&source, false);
        for unmarked in &scanned.unmarked {
            report
                .sleeps
                .push(format!("{file}:{}: {}", unmarked.line, unmarked.text));
        }
        for named in &scanned.named_debug {
            let name = named.name.as_deref().unwrap_or("<not a literal>");
            src_events.push((
                file.clone(),
                format!(
                    "{file}:{}: {} event `{}` is named `{name}`; a DEBUG or TRACE \
                     event has no name except a sweep ({})",
                    named.line,
                    named.level,
                    named.text,
                    NAMED_DEBUG_SWEEPS.join(", "),
                ),
            ));
        }
        for unnamed in &scanned.unnamed_events {
            src_events.push((
                file.clone(),
                format!(
                    "{file}:{}: {} event `{}` has no name; an INFO, WARN or ERROR \
                     event has one",
                    unnamed.line, unnamed.level, unnamed.text
                ),
            ));
        }
        note_modules(file, &scanned, &mut whole);
    }
    let mut scanned_whole = BTreeSet::new();
    while let Some(file) = whole.pop_front() {
        if !scanned_whole.insert(file.clone()) {
            continue;
        }
        files_scanned += 1;
        let source = read(&file);
        let scanned = scan(&source, true);
        // Whole-file test code is where nearly all test code is, and
        // until 2026-12-31 its sleeps were scanned and then dropped:
        // only the `src` loop above collected them, so the rule held
        // for a test item inside `src/` and not for anything under a
        // crate's `tests/`. Found by adding an unmarked sleep to a
        // crate the enumeration had just started reaching, and getting
        // a green run (bead mimid-hehk.357).
        for unmarked in &scanned.unmarked {
            report
                .sleeps
                .push(format!("{file}:{}: {}", unmarked.line, unmarked.text));
        }
        note_modules(&file, &scanned, &mut whole);
    }
    for (file, finding) in src_events {
        if !test_files.contains(&file) {
            report.events.push(finding);
        }
    }
    // A src/ file scanned for its test items and then found to be a
    // test module is reported twice; once is enough.
    report.sleeps.sort();
    report.sleeps.dedup();
    report.events.sort();
    report.events.dedup();
    assert!(files_scanned > 100, "scanned only {files_scanned} files");
    report
}

#[test]
fn every_sleep_in_test_code_says_the_clock_is_the_event() {
    let report = &report().sleeps;
    assert!(
        report.is_empty(),
        "{} sleep(s) in test code without `{MARKER} <why>` on the line \
         (AGENTS.md: tests wait on events, never on clocks; wait on the \
         event, or say why the clock is it):\n{}",
        report.len(),
        report.join("\n")
    );
}

#[test]
fn every_event_follows_the_identity_policy() {
    let report = &report().events;
    assert!(
        report.is_empty(),
        "{} event(s) outside test code break mimid-telemetry's \
         event-identity policy (INFO, WARN and ERROR events are named; \
         DEBUG and TRACE events are not, except a sweep):\n{}",
        report.len(),
        report.join("\n")
    );
}
