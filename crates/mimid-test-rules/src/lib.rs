//! The rules mimid's test code keeps that no compiler checks, checked by
//! reading the sources.
//!
//! One rule so far, AGENTS.md's "Tests wait on events, never on clocks"
//! (bead mimid-67e0): no `sleep` in test code unless the clock is the
//! event, and then the call's line says so with
//! `// clock is the event: <why>`. A sleep standing in for "it has
//! happened by now" is a guess that a loaded machine overruns, and a
//! sleep in a loop is a poll; both have an event to wait on instead.
//!
//! The library is pure: it reads the text of a file it is given and says
//! which lines break the rule and which other files are test code. The
//! test in `tests/workspace.rs` walks the workspace and applies it, so
//! `cargo test --workspace` fails on a new unmarked sleep and names its
//! file and line.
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

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::ops::Range;

/// The comment that allows a sleep: on the call's own line, followed by
/// a reason that is not empty.
pub const MARKER: &str = "// clock is the event:";

/// The functions whose call is a sleep: `std::thread::sleep`,
/// `tokio::time::sleep` and `sleep_until`, and the long-deprecated
/// `std::thread::sleep_ms`.
pub const SLEEPS: &[&str] = &["sleep", "sleep_until", "sleep_ms"];

/// One sleep that breaks the rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unmarked {
    /// The line of the call, from 1.
    pub line: usize,
    /// That line, trimmed.
    pub text: String,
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
    Scan {
        unmarked,
        test_modules,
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
}
