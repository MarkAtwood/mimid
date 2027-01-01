//! The rules mimid's test code and events keep that no compiler checks,
//! checked by reading the sources.
//!
//! Two rules so far:
//!
//! - AGENTS.md's "Tests wait on events, never on clocks" (bead
//!   mimid-67e0): no `sleep` in test code unless the clock is the event,
//!   and then the call's line says so with
//!   `// clock is the event: <why>`. A sleep standing in for "it has
//!   happened by now" is a guess that a loaded machine overruns, and a
//!   sleep in a loop is a poll; both have an event to wait on instead.
//! - mimid-telemetry's event-identity policy (bead mimid-hehk.207): an
//!   INFO, WARN or ERROR event has a `name:`, and a DEBUG or TRACE event
//!   has none, except the named sweeps in [`NAMED_DEBUG_SWEEPS`].
//!
//! The library is pure: it reads the text of a file it is given and says
//! which lines break a rule and which other files are test code. The
//! tests in `tests/workspace.rs` walk the workspace and apply it, so
//! `cargo test --workspace` fails on a new unmarked sleep or a misnamed
//! event and names its file and line.
//!
//! What counts as test code: every file under a crate's `tests/`; in
//! `src/`, a file named `tests.rs` or `*_tests.rs`, a file a test module
//! declares (`#[cfg(test)] mod name;`, with or without `#[path]`) and the
//! modules it declares in turn, and the item that follows any
//! `#[cfg(...)]` naming `test` outside a `not(...)`, with balanced
//! `not(...)` groups blanked before the search.
//!
//! # Limitations
//!
//! - It reads text, not a syntax tree. Comments, strings and character
//!   literals are blanked before looking, so a sleep named in one is not
//!   a call; but a macro that expands to a sleep, a sleep reached through
//!   a function pointer (`.then(sleep)`), or one renamed on import
//!   (`use tokio::time::sleep as nap`) is not seen.
//! - Only calls named `sleep`, `sleep_until` or `sleep_ms` are looked
//!   for. A test that waits on a clock another way, with
//!   `interval().tick()`, a `yield_now()` loop, or a short
//!   `recv_timeout()` (or a similar timed receive), is not seen, so a
//!   green run does not show that every test waits on events.
//! - The item under a test `cfg` ends at the first `;` or at the `}`
//!   matching the first `{`; for an item that does not start with a
//!   keyword (a field, an argument, a match arm), also at a `,` or a
//!   closing bracket at its own depth. A strange item can end early, so
//!   a sleep in it is missed, never reported falsely.
//! - A file is test code by where it is and how it is declared, not by
//!   what compiles it: a helper under `src/` that only tests call but
//!   that is not declared under a test `cfg` is not checked.
//! - A `cfg` naming `test` is found by blanking balanced `not(...)`
//!   groups. If a `not(` has no closing `)`, or the text still holds a
//!   string literal (normally blanked), the cfg is skipped as it was
//!   when any `not(` was skipped: test code can be missed, never
//!   reported falsely.
//! - Events are found as `LEVEL!(...)` macros (`trace`, `debug`, `info`,
//!   `warn`, `error`, with or without the `tracing::` path) and as
//!   `tracing::event!(Level::LEVEL, ...)`. An event made by another
//!   macro, a wrapper, or a `log` crate call is not seen, and a
//!   `tracing::event!` whose level is an expression is not classified.
//! - Only a top-level `name:` argument names an event. A `name = value`
//!   field, a `name` field shorthand, or a `name:` inside a value does
//!   not. A name that is not a string literal counts as named for INFO,
//!   WARN and ERROR, but not as one of [`NAMED_DEBUG_SWEEPS`].
//! - Nothing checks that INFO, WARN and ERROR names are lower snake case,
//!   unique or stable, or that a DEBUG name is the INFO name of the same
//!   sweep; the policy's three sweeps are listed in
//!   [`NAMED_DEBUG_SWEEPS`].

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};

/// The comment that allows a sleep: on the call's own line, followed by
/// a reason that is not empty.
/// The workspace root: the nearest ancestor whose `Cargo.toml` declares
/// a `[workspace]`.
///
/// # Panics
///
/// If no ancestor of this crate declares one.
#[must_use]
pub fn workspace_root() -> PathBuf {
    for dir in Path::new(env!("CARGO_MANIFEST_DIR")).ancestors() {
        let manifest = dir.join("Cargo.toml");
        if let Ok(text) = fs::read_to_string(&manifest)
            && text.lines().any(|line| line.trim_end() == "[workspace]")
        {
            return dir.to_path_buf();
        }
    }
    panic!("no ancestor of this crate declares a [workspace]");
}

/// Every crate the workspace builds, by directory, in path order.
///
/// Every rule in this crate is checked over these. Walking `crates/`
/// instead would describe the tree rather than ask what the workspace
/// means: it is right only while `members` is `["crates/*"]`, and the
/// day a member is added anywhere else each rule would skip it in
/// silence -- a crate published with no `NOTICE`, a fixture with no
/// hash, a `sleep` with no marker, and a green run either way. Found on
/// 2026-12-31, after the emls repository found the same coincidence in
/// its own licence gate; there a silent skip would have been the second
/// time crates shipped without the notice Apache-2.0 §4(d) requires.
/// Bead mimid-hehk.357.
///
/// A pattern this cannot resolve is a panic, never a skip, which is the
/// whole point: the failure has to be louder than the bug it replaced.
///
/// # Panics
///
/// If the root manifest has no `members` key, if it has an `exclude`
/// key (which this does not apply, and ignoring it would check a crate
/// the workspace does not build), if a member pattern is neither a
/// literal path nor one ending in `/*`, or if a literal member names no
/// crate.
#[must_use]
pub fn member_crates() -> Vec<PathBuf> {
    let root = workspace_root();
    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read the root manifest");
    assert!(
        !in_workspace_section(&manifest, "exclude"),
        "the workspace has an `exclude` key, which `member_crates` does not apply: \
         teach it to, or the rules in this crate will check a crate the workspace \
         does not build"
    );
    let mut dirs = Vec::new();
    for pattern in members_of(&manifest) {
        if let Some(parent) = pattern.strip_suffix("/*") {
            assert!(
                !parent.contains('*'),
                "member pattern {pattern:?} has a wildcard this cannot resolve"
            );
            let here = root.join(parent);
            let entries =
                fs::read_dir(&here).unwrap_or_else(|e| panic!("list {}: {e}", here.display()));
            for entry in entries {
                let path = entry.expect("read a directory entry").path();
                if path.join("Cargo.toml").is_file() {
                    dirs.push(path);
                }
            }
        } else {
            assert!(
                !pattern.contains(['*', '?', '[']),
                "member pattern {pattern:?} is neither a literal path nor `<dir>/*`"
            );
            let path = root.join(&pattern);
            assert!(
                path.join("Cargo.toml").is_file(),
                "member {pattern:?} has no Cargo.toml"
            );
            dirs.push(path);
        }
    }
    assert!(!dirs.is_empty(), "the workspace builds no crate");
    dirs.sort();
    dirs
}

/// Whether `key` is set at the top level of the manifest's
/// `[workspace]` table.
fn in_workspace_section(manifest: &str, key: &str) -> bool {
    let mut inside = false;
    for line in manifest.lines().map(str::trim_end) {
        if line.starts_with('[') {
            inside = line == "[workspace]";
            continue;
        }
        if inside && line.trim_start().starts_with(key) {
            return true;
        }
    }
    false
}

/// The `members` patterns of the manifest's `[workspace]` table, which
/// may be written on one line or several.
///
/// # Panics
///
/// If there is no `members` key, or its array is never closed.
fn members_of(manifest: &str) -> Vec<String> {
    let mut inside = false;
    let mut collecting = String::new();
    let mut found = false;
    for line in manifest.lines().map(str::trim_end) {
        if !found && line.starts_with('[') {
            inside = line == "[workspace]";
            continue;
        }
        if !found && inside && line.trim_start().starts_with("members") {
            found = true;
        }
        if found {
            collecting.push_str(line);
            if line.contains(']') {
                break;
            }
            collecting.push(' ');
        }
    }
    assert!(found, "the root manifest has no [workspace] members key");
    assert!(
        collecting.contains(']'),
        "the [workspace] members array is never closed"
    );
    let open = collecting.find('[').expect("the array opens");
    let close = collecting.rfind(']').expect("the array closes");
    let mut patterns = Vec::new();
    let mut rest = &collecting[open + 1..close];
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let end = after.find('"').expect("a member string is never closed");
        patterns.push(after[..end].to_owned());
        rest = &after[end + 1..];
    }
    assert!(
        !patterns.is_empty(),
        "the [workspace] members array is empty"
    );
    patterns
}

pub const MARKER: &str = "// clock is the event:";

/// The functions whose call is a sleep: `std::thread::sleep`,
/// `tokio::time::sleep` and `sleep_until`, and the long-deprecated
/// `std::thread::sleep_ms`.
pub const SLEEPS: &[&str] = &["sleep", "sleep_until", "sleep_ms"];

/// The DEBUG events mimid-telemetry's policy lets keep a name: a sweep
/// that found nothing to do, named as the INFO event it would otherwise
/// have been, so one query shows those sweeps.
pub const NAMED_DEBUG_SWEEPS: &[&str] = &["blob_sweep", "client_idle_sweep", "message_sweep"];

/// One sleep that breaks the rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unmarked {
    /// The line of the call, from 1.
    pub line: usize,
    /// That line, trimmed.
    pub text: String,
}

/// One event that breaks the event-identity policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Misnamed {
    /// The line of the event macro, from 1.
    pub line: usize,
    /// That line, trimmed.
    pub text: String,
    /// The macro's level, as `DEBUG`, `TRACE`, `INFO`, `WARN` or
    /// `ERROR`.
    pub level: &'static str,
    /// The `name:` value when it is a string literal.
    pub name: Option<String>,
}

/// What [`scan`] found in one file.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Scan {
    /// Sleeps in test code without a [`MARKER`] and a reason on their
    /// line.
    pub unmarked: Vec<Unmarked>,
    /// The out-of-line modules the file declares that are test code: as
    /// the `#[path]` given, or as the name, for [`module_file`].
    pub test_modules: Vec<Declared>,
    /// DEBUG and TRACE events outside test code that carry a `name:`
    /// other than one of [`NAMED_DEBUG_SWEEPS`].
    pub named_debug: Vec<Misnamed>,
    /// INFO, WARN and ERROR events outside test code with no `name:`.
    pub unnamed_events: Vec<Misnamed>,
}

/// An out-of-line module a file declares (`mod name;`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Declared {
    /// `mod name;`, found where Rust looks for it.
    Name(String),
    /// `#[path = "..."] mod name;`, relative to the declaring file's
    /// directory.
    Path(String),
}

/// Scans `source`. With `whole_file` every line is test code, as in a
/// file under `tests/`; otherwise only the items under a test `cfg` are,
/// and only their out-of-line modules are returned.
#[must_use]
pub fn scan(source: &str, whole_file: bool) -> Scan {
    let code = code_only(source);
    let starts = line_starts(source);
    let mut regions: Vec<Range<usize>> = Vec::new();
    let mut test_modules = Vec::new();
    if whole_file || inner_test_cfg(&code) {
        regions.push(0..code.len());
        test_modules.extend(
            modules_declared(source, &code)
                .into_iter()
                .map(|(declared, _)| declared),
        );
    } else {
        for (region, declared) in test_items(source, &code) {
            regions.push(region);
            test_modules.extend(declared);
        }
    }
    let mut unmarked = Vec::new();
    let mut seen = BTreeSet::new();
    for at in sleep_calls(&code) {
        if !regions.iter().any(|r| r.contains(&at)) {
            continue;
        }
        let line = line_of(&starts, at);
        if !seen.insert(line) {
            continue;
        }
        let text = source.lines().nth(line - 1).unwrap_or_default();
        if !marked(text) {
            unmarked.push(Unmarked {
                line,
                text: text.trim().to_owned(),
            });
        }
    }
    let (named_debug, unnamed_events) = event_names(source, &code, &starts, &regions);
    Scan {
        unmarked,
        test_modules,
        named_debug,
        unnamed_events,
    }
}

/// Whether `line` carries [`MARKER`] followed by a reason.
#[must_use]
pub fn marked(line: &str) -> bool {
    line.find(MARKER)
        .is_some_and(|at| !line[at + MARKER.len()..].trim().is_empty())
}

/// Whether a file named `name` under `src/` is test code by its name.
#[must_use]
pub fn test_file_name(name: &str) -> bool {
    name == "tests.rs" || name.ends_with("_tests.rs")
}

/// Where Rust looks for module `name` declared in the file at `file`
/// (a path relative to anything, with `/` separators): beside a
/// `lib.rs`, `main.rs` or `mod.rs`, otherwise in a directory named after
/// the file. The two candidates, `name.rs` first, then `name/mod.rs`.
#[must_use]
pub fn module_file(file: &str, declared: &Declared) -> Vec<String> {
    let (dir, stem) = match file.rsplit_once('/') {
        Some((dir, name)) => (dir, name.trim_end_matches(".rs")),
        None => ("", file.trim_end_matches(".rs")),
    };
    let join = |a: &str, b: &str| {
        if a.is_empty() {
            b.to_owned()
        } else {
            format!("{a}/{b}")
        }
    };
    match declared {
        Declared::Path(path) => vec![join(dir, path)],
        Declared::Name(name) => {
            let base = if matches!(stem, "lib" | "main" | "mod") {
                dir.to_owned()
            } else {
                join(dir, stem)
            };
            vec![
                join(&base, &format!("{name}.rs")),
                join(&base, &format!("{name}/mod.rs")),
            ]
        }
    }
}

/// `source` with every comment, string literal and character literal
/// replaced by spaces, byte for byte, its line breaks kept, so offsets
/// and lines in it are those of `source`.
#[must_use]
pub fn code_only(source: &str) -> Vec<u8> {
    let s = source.as_bytes();
    let mut out = s.to_vec();
    let blank = |out: &mut Vec<u8>, range: Range<usize>| {
        for byte in &mut out[range] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    };
    let mut i = 0;
    while i < s.len() {
        let next = s.get(i + 1).copied();
        match s[i] {
            b'/' if next == Some(b'/') => {
                let end = s[i..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(s.len(), |p| i + p);
                blank(&mut out, i..end);
                i = end;
            }
            b'/' if next == Some(b'*') => {
                let mut depth = 0usize;
                let mut j = i;
                while j < s.len() {
                    if s[j..].starts_with(b"/*") {
                        depth += 1;
                        j += 2;
                    } else if s[j..].starts_with(b"*/") {
                        depth -= 1;
                        j += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        j += 1;
                    }
                }
                blank(&mut out, i..j);
                i = j;
            }
            b'r' | b'b' if !ident_continue_before(s, i) && raw_string_at(s, i).is_some() => {
                let end = raw_string_at(s, i).unwrap_or(s.len());
                blank(&mut out, i..end);
                i = end;
            }
            b'"' => {
                let mut j = i + 1;
                while j < s.len() && s[j] != b'"' {
                    j += if s[j] == b'\\' { 2 } else { 1 };
                }
                let end = (j + 1).min(s.len());
                blank(&mut out, i..end);
                i = end;
            }
            b'\'' => match char_literal_end(s, i) {
                Some(end) => {
                    blank(&mut out, i..end);
                    i = end;
                }
                // A lifetime or a label.
                None => i += 1,
            },
            _ => i += 1,
        }
    }
    out
}

fn ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

fn ident_continue_before(s: &[u8], i: usize) -> bool {
    i > 0 && ident_continue(s[i - 1])
}

/// The end of a raw string (`r"..."`, `r#"..."#`, `br#"..."#`) starting
/// at `i`, if one does.
fn raw_string_at(s: &[u8], i: usize) -> Option<usize> {
    let mut j = i;
    if s[j] == b'b' {
        j += 1;
    }
    if s.get(j) != Some(&b'r') {
        return None;
    }
    j += 1;
    let hashes = s[j..].iter().take_while(|&&b| b == b'#').count();
    j += hashes;
    if s.get(j) != Some(&b'"') {
        return None;
    }
    j += 1;
    let mut close = vec![b'"'];
    close.extend(std::iter::repeat_n(b'#', hashes));
    let found = s[j..].windows(close.len()).position(|w| w == close);
    Some(found.map_or(s.len(), |p| j + p + close.len()))
}

/// The end of a character literal starting at the quote at `i`, or
/// `None` for a lifetime or label.
fn char_literal_end(s: &[u8], i: usize) -> Option<usize> {
    let first = *s.get(i + 1)?;
    if first == b'\\' {
        // An escape: to the next quote after it ('\'' and '\\' included).
        let from = i + 3;
        return s
            .get(from..)?
            .iter()
            .position(|&b| b == b'\'')
            .map(|p| from + p + 1);
    }
    let len = match first {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    };
    (s.get(i + 1 + len) == Some(&b'\'')).then_some(i + 2 + len)
}

fn line_starts(source: &str) -> Vec<usize> {
    std::iter::once(0)
        .chain(source.match_indices('\n').map(|(i, _)| i + 1))
        .collect()
}

/// The line, from 1, of offset `at`.
fn line_of(starts: &[usize], at: usize) -> usize {
    starts.partition_point(|&start| start <= at)
}

/// The offsets of each call of one of [`SLEEPS`] in `code`.
fn sleep_calls(code: &[u8]) -> Vec<usize> {
    let mut found = Vec::new();
    let mut i = 0;
    while i < code.len() {
        if ident_start(code[i]) && !ident_continue_before(code, i) {
            let end = i + code[i..].iter().take_while(|&&b| ident_continue(b)).count();
            let word = &code[i..end];
            if SLEEPS.iter().any(|s| s.as_bytes() == word) {
                let after = code[end..]
                    .iter()
                    .find(|b| !b.is_ascii_whitespace())
                    .copied();
                if after == Some(b'(') {
                    found.push(i);
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    found
}

/// A level an event macro can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    fn of(word: &[u8]) -> Option<Self> {
        match word {
            b"trace" => Some(Self::Trace),
            b"debug" => Some(Self::Debug),
            b"info" => Some(Self::Info),
            b"warn" => Some(Self::Warn),
            b"error" => Some(Self::Error),
            _ => None,
        }
    }

    fn of_tracing(word: &[u8]) -> Option<Self> {
        match word {
            b"TRACE" => Some(Self::Trace),
            b"DEBUG" => Some(Self::Debug),
            b"INFO" => Some(Self::Info),
            b"WARN" => Some(Self::Warn),
            b"ERROR" => Some(Self::Error),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }

    fn diagnostic(self) -> bool {
        matches!(self, Self::Trace | Self::Debug)
    }
}

/// Each `LEVEL!(...)` or `tracing::event!(Level::LEVEL, ...)` in `code`:
/// its offset, level, and `name:` argument. `None` is no `name:`;
/// `Some(None)` is a `name:` whose value is not a string literal.
fn event_calls(source: &str, code: &[u8]) -> Vec<(usize, Level, Option<Option<String>>)> {
    let mut found = Vec::new();
    let mut i = 0;
    while i < code.len() {
        if !ident_start(code[i]) || ident_continue_before(code, i) {
            i += 1;
            continue;
        }
        let end = i + code[i..].iter().take_while(|&&b| ident_continue(b)).count();
        let word = &code[i..end];
        let level = Level::of(word);
        if (level.is_some() || word == b"event")
            && let Some(open) = macro_open(code, end)
            && let Some(close) = matching_paren(code, open)
        {
            let level = level.or_else(|| event_macro_level(code, open + 1, close));
            if let Some(level) = level {
                found.push((i, level, name_argument(source, code, open + 1, close)));
            }
        }
        i = end;
    }
    found
}

/// The `(` of a macro call whose name ends at `from`, if there is one.
fn macro_open(code: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    while code.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    if code.get(i) != Some(&b'!') {
        return None;
    }
    i += 1;
    while code.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    (code.get(i) == Some(&b'(')).then_some(i)
}

/// The offset of the `)` matching the `(` at `open`.
fn matching_paren(code: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (j, &b) in code.iter().enumerate().skip(open) {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(j);
                }
            }
            _ => {}
        }
    }
    None
}

/// The level of `tracing::event!(Level::LEVEL, ...)` among its top-level
/// arguments.
fn event_macro_level(code: &[u8], from: usize, to: usize) -> Option<Level> {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut i = from;
    while i < to {
        match code[i] {
            b'(' => paren += 1,
            b')' => paren -= 1,
            b'[' => bracket += 1,
            b']' => bracket -= 1,
            b'{' => brace += 1,
            b'}' => brace -= 1,
            _ if paren == 0
                && bracket == 0
                && brace == 0
                && ident_start(code[i])
                && !ident_continue_before(code, i) =>
            {
                let end = i + code[i..].iter().take_while(|&&b| ident_continue(b)).count();
                if &code[i..end] == b"Level" {
                    let mut j = end;
                    while code.get(j).is_some_and(u8::is_ascii_whitespace) {
                        j += 1;
                    }
                    if code.get(j..j + 2) == Some(b"::") {
                        j += 2;
                        while code.get(j).is_some_and(u8::is_ascii_whitespace) {
                            j += 1;
                        }
                        let level_end =
                            j + code[j..].iter().take_while(|&&b| ident_continue(b)).count();
                        return Level::of_tracing(&code[j..level_end]);
                    }
                }
                i = end;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The top-level `name:` argument of a macro call, as
/// [`event_calls`] describes.
fn name_argument(source: &str, code: &[u8], from: usize, to: usize) -> Option<Option<String>> {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut i = from;
    while i < to {
        match code[i] {
            b'(' => paren += 1,
            b')' => paren -= 1,
            b'[' => bracket += 1,
            b']' => bracket -= 1,
            b'{' => brace += 1,
            b'}' => brace -= 1,
            _ if paren == 0
                && bracket == 0
                && brace == 0
                && ident_start(code[i])
                && !ident_continue_before(code, i) =>
            {
                let end = i + code[i..].iter().take_while(|&&b| ident_continue(b)).count();
                if &code[i..end] == b"name" {
                    let mut j = end;
                    while code.get(j).is_some_and(u8::is_ascii_whitespace) {
                        j += 1;
                    }
                    if code.get(j) == Some(&b':') {
                        return Some(string_literal_at(source, j + 1));
                    }
                }
                i = end;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The string literal starting after `from` whitespace, if there is one.
/// Escapes are kept as written: none of [`NAMED_DEBUG_SWEEPS`] has one.
fn string_literal_at(source: &str, from: usize) -> Option<String> {
    let s = source.as_bytes();
    let mut i = from;
    while s.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    if s.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    let mut out = Vec::new();
    while i < s.len() {
        match s[i] {
            b'"' => return String::from_utf8(out).ok(),
            b'\\' => {
                out.push(b'\\');
                if let Some(&next) = s.get(i + 1) {
                    out.push(next);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    None
}

/// The events in `source` that break the identity policy, with those
/// inside `regions` (test code) left out.
fn event_names(
    source: &str,
    code: &[u8],
    starts: &[usize],
    regions: &[Range<usize>],
) -> (Vec<Misnamed>, Vec<Misnamed>) {
    let mut named_debug = Vec::new();
    let mut unnamed_events = Vec::new();
    for (at, level, name) in event_calls(source, code) {
        if regions.iter().any(|r| r.contains(&at)) {
            continue;
        }
        let line = line_of(starts, at);
        let text = source
            .lines()
            .nth(line - 1)
            .unwrap_or_default()
            .trim()
            .to_owned();
        if level.diagnostic() {
            if let Some(name) = name {
                let allowed = level == Level::Debug
                    && name
                        .as_deref()
                        .is_some_and(|n| NAMED_DEBUG_SWEEPS.contains(&n));
                if !allowed {
                    named_debug.push(Misnamed {
                        line,
                        text,
                        level: level.as_str(),
                        name,
                    });
                }
            }
        } else if name.is_none() {
            unnamed_events.push(Misnamed {
                line,
                text,
                level: level.as_str(),
                name: None,
            });
        }
    }
    (named_debug, unnamed_events)
}

/// The attribute starting at the `#` at `i`: its end, and its text with
/// the whitespace taken out.
fn attribute_at(code: &[u8], i: usize) -> Option<(usize, String)> {
    let mut j = i + 1;
    if code.get(j) == Some(&b'!') {
        j += 1;
    }
    while code.get(j).is_some_and(u8::is_ascii_whitespace) {
        j += 1;
    }
    if code.get(j) != Some(&b'[') {
        return None;
    }
    let mut depth = 0usize;
    while j < code.len() {
        match code[j] {
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    let text: String = String::from_utf8_lossy(&code[i..=j])
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect();
                    return Some((j + 1, text));
                }
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// Whether an attribute's text (whitespace taken out) is a `cfg` that
/// names `test` outside a `not(...)`: balanced `not(...)` groups are
/// blanked first, so `#[cfg(all(test, not(windows)))]` counts and
/// `#[cfg(not(test))]` does not.
///
/// Two cases keep the old conservative answer, no: a `not(` with no
/// closing `)`, and text that still holds a string literal (normally
/// [`code_only`] has blanked it), where a `not(` in the value cannot be
/// told from a predicate.
fn test_cfg(text: &str) -> bool {
    let body = text
        .strip_prefix("#![cfg(")
        .or_else(|| text.strip_prefix("#[cfg("));
    let Some(body) = body else {
        return false;
    };
    if body.contains('"') {
        return !body.contains("not(") && names_test(body);
    }
    let Some(without_not) = blank_not_groups(body) else {
        return false;
    };
    names_test(&without_not)
}

/// Whether `body` names `test` as a word.
fn names_test(body: &str) -> bool {
    body.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|word| word == "test")
}

/// `body` with every balanced `not(...)` group replaced by spaces, or
/// `None` if a `not(` has no closing `)`.
fn blank_not_groups(body: &str) -> Option<String> {
    let bytes = body.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i..].starts_with(b"not(") || ident_continue_before(bytes, i) {
            i += 1;
            continue;
        }
        let mut depth = 0usize;
        let mut close = None;
        for (offset, &b) in bytes[i + 3..].iter().enumerate() {
            match b {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i + 3 + offset);
                        break;
                    }
                }
                _ => {}
            }
        }
        let close = close?;
        out[i..=close].fill(b' ');
        i = close + 1;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Whether the file has an inner `#![cfg(test)]`, which makes all of it
/// test code.
fn inner_test_cfg(code: &[u8]) -> bool {
    (0..code.len()).any(|i| {
        code[i] == b'#'
            && code.get(i + 1) == Some(&b'!')
            && attribute_at(code, i).is_some_and(|(_, text)| test_cfg(&text))
    })
}

/// The keywords an item can start with, after which a `,` does not end
/// it.
const ITEM_KEYWORDS: &[&str] = &[
    "pub",
    "fn",
    "mod",
    "impl",
    "struct",
    "enum",
    "union",
    "use",
    "const",
    "static",
    "type",
    "trait",
    "macro_rules",
    "async",
    "unsafe",
    "extern",
    "let",
];

/// The `#[path = "..."]` value of an attribute, read from `source` over
/// the attribute's span (the string is blanked in the code).
fn path_attribute(source: &str, span: Range<usize>, text: &str) -> Option<String> {
    if !text.starts_with("#[path=") {
        return None;
    }
    let raw = &source[span];
    let open = raw.find('"')?;
    let close = raw[open + 1..].find('"')?;
    Some(raw[open + 1..open + 1 + close].to_owned())
}

/// Each item under a test `cfg` in `code`: its span, from the attribute,
/// and the out-of-line module it declares, if it is one.
fn test_items(source: &str, code: &[u8]) -> Vec<(Range<usize>, Option<Declared>)> {
    let mut items = Vec::new();
    let mut i = 0;
    while i < code.len() {
        if code[i] != b'#' {
            i += 1;
            continue;
        }
        let Some((end, text)) = attribute_at(code, i) else {
            i += 1;
            continue;
        };
        if !test_cfg(&text) || text.starts_with("#!") {
            i = end;
            continue;
        }
        let (item_end, declared) = item_after(source, code, end);
        items.push((i..item_end, declared));
        i = end;
    }
    items
}

/// Every out-of-line module `code` declares (`mod name;`), with the
/// offset of its `mod`.
fn modules_declared(source: &str, code: &[u8]) -> Vec<(Declared, usize)> {
    let mut found = Vec::new();
    let mut path = None;
    let mut i = 0;
    while i < code.len() {
        if code[i] == b'#'
            && let Some((end, text)) = attribute_at(code, i)
        {
            if let Some(p) = path_attribute(source, i..end, &text) {
                path = Some(p);
            }
            i = end;
            continue;
        }
        if ident_start(code[i]) && !ident_continue_before(code, i) {
            let end = i + code[i..].iter().take_while(|&&b| ident_continue(b)).count();
            if &code[i..end] == b"mod" {
                if let Some(name) = out_of_line_module(code, end) {
                    let declared = path.take().map_or(Declared::Name(name), Declared::Path);
                    found.push((declared, i));
                }
            } else if !matches!(&code[i..end], b"pub" | b"crate" | b"super" | b"in") {
                path = None;
            }
            i = end;
            continue;
        }
        if matches!(code[i], b';' | b'{' | b'}') {
            path = None;
        }
        i += 1;
    }
    found
}

/// The name of the module declared by `mod name;` whose `mod` ends at
/// `end`, if the declaration is out of line.
fn out_of_line_module(code: &[u8], end: usize) -> Option<String> {
    let rest = &code[end..];
    let skip = rest.iter().take_while(|b| b.is_ascii_whitespace()).count();
    let name_len = rest[skip..]
        .iter()
        .take_while(|&&b| ident_continue(b))
        .count();
    if skip == 0 || name_len == 0 {
        return None;
    }
    let name = String::from_utf8_lossy(&rest[skip..skip + name_len]).into_owned();
    let after = rest[skip + name_len..]
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .copied();
    (after == Some(b';')).then_some(name)
}

/// The end of the item that starts at `from` (after a test `cfg`), and
/// the out-of-line module it declares, if it is one.
fn item_after(source: &str, code: &[u8], from: usize) -> (usize, Option<Declared>) {
    // Further attributes, and a `#[path]` among them.
    let mut i = from;
    let mut path = None;
    loop {
        while i < code.len() && code[i].is_ascii_whitespace() {
            i += 1;
        }
        if code.get(i) == Some(&b'#')
            && let Some((end, text)) = attribute_at(code, i)
        {
            if let Some(p) = path_attribute(source, i..end, &text) {
                path = Some(p);
            }
            i = end;
            continue;
        }
        break;
    }
    let start = i;
    let first_word: String = code[start..]
        .iter()
        .take_while(|&&b| ident_continue(b))
        .map(|&b| b as char)
        .collect();
    let is_item = ITEM_KEYWORDS.contains(&first_word.as_str());
    let mut depth = 0isize;
    let mut j = start;
    while j < code.len() {
        match code[j] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => {
                depth -= 1;
                if depth < 0 {
                    return (j, None);
                }
            }
            b'}' if depth == 0 => return (j, None),
            b',' if depth == 0 && !is_item => return (j, None),
            b';' if depth == 0 => {
                // `[pub[(crate)]] mod name;`: the last two words.
                let words: Vec<&[u8]> = code[start..j]
                    .split(|&b| !ident_continue(b))
                    .filter(|w| !w.is_empty())
                    .collect();
                let declared = match words.as_slice() {
                    [.., b"mod", name] => Some(path.take().map_or_else(
                        || Declared::Name(String::from_utf8_lossy(name).into_owned()),
                        Declared::Path,
                    )),
                    _ => None,
                };
                return (j + 1, declared);
            }
            b'{' if depth == 0 => return (matching_brace(code, j), None),
            _ => {}
        }
        j += 1;
    }
    (code.len(), None)
}

/// The offset just past the `}` matching the `{` at `open`.
fn matching_brace(code: &[u8], open: usize) -> usize {
    let mut depth = 0usize;
    for (j, &b) in code.iter().enumerate().skip(open) {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return j + 1;
                }
            }
            _ => {}
        }
    }
    code.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(scan: &Scan) -> Vec<usize> {
        scan.unmarked.iter().map(|u| u.line).collect()
    }

    #[test]
    fn every_kind_of_sleep_in_a_test_file_is_found() {
        let source = "\
fn a() {
    std::thread::sleep(d);
    tokio::time::sleep(d).await;
    tokio::time::sleep_until(t).await;
    #[allow(deprecated)]
    std::thread::sleep_ms(5);
    sleep (d).await;
}
";
        assert_eq!(lines(&scan(source, true)), [2, 3, 4, 6, 7]);
    }

    #[test]
    fn a_marker_with_a_reason_allows_its_line_only() {
        let source = "\
tokio::time::sleep(d).await; // clock is the event: the message is due then
tokio::time::sleep(d).await; // clock is the event:
tokio::time::sleep(d).await; // clock is the event:
tokio::time::sleep(d).await; // the clock is the event, honest
// clock is the event: the next line
tokio::time::sleep(d).await;
";
        assert_eq!(lines(&scan(source, true)), [2, 3, 4, 6]);
    }

    #[test]
    fn names_in_comments_strings_and_other_words_are_not_calls() {
        let source = r##"
// tokio::time::sleep(d) in a comment
/* sleep(d) /* nested */ sleep(d) */
let s = "sleep(d)";
let r = r#"sleep(d) " still"#;
let c = '"'; let q = '\''; fn f<'a>(x: &'a str) {}
let n = no_sleep(d) + sleeps(d) + sleep_untilx(d);
let f = Duration::sleep;
"##;
        assert_eq!(lines(&scan(source, true)), Vec::<usize>::new());
    }

    #[test]
    fn in_src_only_test_cfg_items_are_test_code() {
        let source = "\
async fn production() {
    tokio::time::sleep(BACKOFF).await;
}

struct S {
    #[cfg(test)]
    points: u8,
    other: u8,
}

fn also_production() { tokio::time::sleep(x); }

#[cfg(test)]
mod tests {
    fn helper() {
        if x { y(); }
        tokio::time::sleep(d);
    }
}

#[cfg(any(test, feature = \"testing\"))]
fn testing() { std::thread::sleep(d); }

#[cfg(not(test))]
fn not_test() { std::thread::sleep(d); }

fn last() { tokio::time::sleep(d); }
";
        assert_eq!(lines(&scan(source, false)), [17, 22]);
    }

    #[test]
    fn a_not_group_beside_test_does_not_hide_the_cfg() {
        let source = "\
#[cfg(all(test, not(windows)))]
mod tests {
    fn waits() {
        std::thread::sleep(d);
    }
}
";
        assert_eq!(lines(&scan(source, false)), [4]);
    }

    #[test]
    fn not_test_is_not_test_code() {
        let source = "\
#[cfg(not(test))]
fn production_only() {
    std::thread::sleep(d);
}
";
        assert_eq!(lines(&scan(source, false)), Vec::<usize>::new());
    }

    #[test]
    fn nested_and_multiline_not_groups_are_balanced() {
        let source = "\
#[cfg(all(test, not(any(windows, not(target_os = \"linux\")))))]
fn nested() {
    std::thread::sleep(d);
}

#[cfg(all(
    test,
    not(any(windows, target_os = \"linux\")),
))]
fn multiline() {
    std::thread::sleep(d);
}
";
        assert_eq!(lines(&scan(source, false)), [3, 11]);
    }

    #[test]
    fn a_cfg_value_holding_not_does_not_hide_test() {
        let source = "\
#[cfg(all(test, feature = \"not(windows)\"))]
fn f() {
    std::thread::sleep(d);
}
";
        assert_eq!(lines(&scan(source, false)), [3]);
    }

    #[test]
    fn an_unbalanced_or_unblanked_not_keeps_the_conservative_answer() {
        assert!(!test_cfg("#[cfg(all(test, not(windows]"));
        assert!(test_cfg("#[cfg(all(test, not(windows)))]"));
        // A string literal reaching test_cfg unblanked makes `not(`
        // ambiguous, so the old "any not( skips" reading is kept.
        assert!(!test_cfg(r#"#[cfg(all(test, feature = "not(windows)"))]"#));
        // Without `not(`, a string value is no obstacle.
        assert!(test_cfg(r#"#[cfg(all(test, feature = "testing"))]"#));
    }

    #[test]
    fn test_modules_declared_out_of_line_are_returned() {
        let source = "\
mod production;
#[cfg(test)]
mod name_tests;
#[cfg(test)]
#[path = \"other_tests.rs\"]
mod resume_tests;
#[cfg(test)]
pub(crate) mod fixtures;
";
        assert_eq!(
            scan(source, false).test_modules,
            [
                Declared::Name("name_tests".to_owned()),
                Declared::Path("other_tests.rs".to_owned()),
                Declared::Name("fixtures".to_owned()),
            ]
        );
        // In a test file, every module it declares is test code.
        assert_eq!(
            scan(
                "mod common;\n#[path = \"common/live.rs\"]\nmod live;\n",
                true
            )
            .test_modules,
            [
                Declared::Name("common".to_owned()),
                Declared::Path("common/live.rs".to_owned()),
            ]
        );
    }

    #[test]
    fn an_inner_test_cfg_makes_the_whole_file_test_code() {
        let source = "#![cfg(test)]\nfn f() { tokio::time::sleep(d); }\n";
        assert_eq!(lines(&scan(source, false)), [2]);
    }

    #[test]
    fn module_files_are_where_rust_looks() {
        let name = |n: &str| Declared::Name(n.to_owned());
        assert_eq!(
            module_file("crates/a/src/lib.rs", &name("x")),
            ["crates/a/src/x.rs", "crates/a/src/x/mod.rs"]
        );
        assert_eq!(
            module_file("crates/a/src/agent.rs", &name("x_tests")),
            [
                "crates/a/src/agent/x_tests.rs",
                "crates/a/src/agent/x_tests/mod.rs"
            ]
        );
        assert_eq!(
            module_file(
                "crates/a/src/verify.rs",
                &Declared::Path("verify_tests.rs".to_owned())
            ),
            ["crates/a/src/verify_tests.rs"]
        );
        assert!(test_file_name("tests.rs"));
        assert!(test_file_name("agent_didwebvh_tests.rs"));
        assert!(!test_file_name("attests.rs"));
    }

    #[test]
    fn info_warn_and_error_events_must_have_a_name() {
        let source = r#"
fn events() {
    tracing::info!("unnamed");
    tracing::warn!(name: "named", "named");
    tracing::error!(target: "t", name: "named", "named");
    tracing::info!(name: name, "an expression is still a name");
    tracing::info!(name, "shorthand is a field, not the event's name");
    tracing::warn!(name = "a field", "a field is not the event's name");
}
"#;
        let found: Vec<usize> = scan(source, false)
            .unnamed_events
            .iter()
            .map(|m| m.line)
            .collect();
        assert_eq!(found, [3, 7, 8]);
    }

    #[test]
    fn debug_events_may_only_keep_a_sweep_name() {
        let source = r#"
fn events() {
    tracing::debug!("unnamed");
    tracing::debug!(name: "agent_outbox_not_yet", "a name");
    tracing::debug!(name: "blob_sweep", "an allowed sweep");
    tracing::trace!(name: "client_idle_sweep", "not a DEBUG sweep");
    tracing::debug!(name: which, "an expression is not a listed sweep");
}
"#;
        let found: Vec<(usize, Option<String>)> = scan(source, false)
            .named_debug
            .into_iter()
            .map(|m| (m.line, m.name))
            .collect();
        assert_eq!(
            found,
            [
                (4, Some("agent_outbox_not_yet".to_owned())),
                (6, Some("client_idle_sweep".to_owned())),
                (7, None),
            ]
        );
    }

    #[test]
    fn a_name_inside_a_field_value_does_not_name_an_event() {
        let source = r#"
fn events() {
    tracing::info!(payload = Wrapper { name: "x" }, "nested");
    tracing::info!(payload = wrap(name: "x"), "nested");
    tracing::info!(target: "name: blanked", "name: blanked");
    tracing::info!(name: "real", payload = Wrapper { name: "x" }, "named");
}
"#;
        let scanned = scan(source, false);
        let found: Vec<usize> = scanned.unnamed_events.iter().map(|m| m.line).collect();
        assert_eq!(found, [3, 4, 5]);
        assert!(scanned.named_debug.is_empty());
    }

    #[test]
    fn the_event_macro_is_read() {
        let source = r#"
fn events() {
    tracing::event!(Level::DEBUG, name: "blob_sweep", "allowed");
    tracing::event!(Level::DEBUG, name: "other", "named");
    tracing::event!(target: "t", Level::WARN, "unnamed");
    tracing::event!(Level::INFO, name: "named", "named");
}
"#;
        let scanned = scan(source, false);
        let debug: Vec<usize> = scanned.named_debug.iter().map(|m| m.line).collect();
        let high: Vec<usize> = scanned.unnamed_events.iter().map(|m| m.line).collect();
        assert_eq!(debug, [4]);
        assert_eq!(high, [5]);
    }

    #[test]
    fn events_in_test_code_are_not_checked() {
        let source = r#"
#[cfg(test)]
mod tests {
    fn f() {
        tracing::debug!(name: "a_test_event", "test");
        tracing::info!("unnamed in test");
    }
}

fn production() {
    tracing::debug!(name: "a_production_event", "production");
}
"#;
        let scanned = scan(source, false);
        let found: Vec<usize> = scanned.named_debug.iter().map(|m| m.line).collect();
        assert_eq!(found, [11]);
        assert!(scanned.unnamed_events.is_empty());
    }
}
