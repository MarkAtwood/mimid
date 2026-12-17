//! AGENTS.md's fixture-provenance rule over the whole workspace: every
//! file under a crate's `tests/fixtures`, `tests/oracle` or `tests/vectors`
//! is named by a SHA-256 row in a `PROVENANCE` file, and every row that
//! names such a file has the file's current hash. A missing `PROVENANCE`,
//! a new fixture without a row, or an edited fixture therefore fails here.
//!
//! Rows are the records this repository already keeps: a 64-digit
//! lower-case SHA-256 and a file name, with an optional source after them.
//! Rows in comments are records too. A name resolves from its `PROVENANCE`
//! file's directory, that directory's parent (for a fixture record's
//! `oracle/...` rows), or the workspace root. Names that resolve outside
//! the fixture trees, such as another repository's source path, are
//! provenance notes rather than records of a local file, and are left to
//! the directory that owns the file.
//!
//! Reads the workspace with std alone; offline, and nothing is built or
//! run.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// The directories below a crate's `tests/` whose files are fixtures.
const RECORD_DIRS: &[&str] = &["fixtures", "oracle", "vectors"];

#[derive(Debug)]
struct Row {
    provenance: PathBuf,
    line: usize,
    expected: String,
    name: String,
}

/// The workspace root: two levels above this crate.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the crate is at crates/<name>")
        .to_path_buf()
}

/// Every file under `dir`, recursively.
fn files_under(dir: &Path, into: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("read directory entry").path();
        if path.is_dir() {
            files_under(&path, into);
        } else if path.is_file() {
            into.push(path);
        }
    }
}

/// Every crate's `tests/fixtures`, `tests/oracle` and `tests/vectors`.
fn record_roots(root: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for krate in fs::read_dir(root.join("crates")).expect("list crates") {
        let krate = krate.expect("read crate entry").path();
        if !krate.join("Cargo.toml").is_file() {
            continue;
        }
        for dir in RECORD_DIRS {
            let path = krate.join("tests").join(dir);
            if path.is_dir() {
                roots.push(path);
            }
        }
    }
    roots.sort();
    roots
}

/// `path` with `.` removed and `..` resolved, without touching the disk.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            _ => out.push(component.as_os_str()),
        }
    }
    out
}

/// A row's hash and file name, ignoring any source after them. Comment
/// markers are optional: several records keep their hashes in comments.
fn parse_row(line: &str) -> Option<(String, String)> {
    let line = line.trim_start();
    let line = line.strip_prefix('#').map_or(line, str::trim_start);
    let mut fields = line.split_whitespace();
    let digest = fields.next()?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let name = fields.next()?;
    Some((digest.to_owned(), name.to_owned()))
}

/// The places a row's file name is resolved, in order.
fn candidates(root: &Path, row: &Row) -> Vec<PathBuf> {
    let dir = row
        .provenance
        .parent()
        .expect("a PROVENANCE file has a directory");
    [
        dir.join(&row.name),
        dir.join("..").join(&row.name),
        root.join(&row.name),
    ]
    .into_iter()
    .map(|path| normalize(&path))
    .collect()
}

fn shown(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

#[test]
fn every_fixture_file_has_a_current_provenance_record() {
    let root = root();
    let roots = record_roots(&root);
    assert!(roots.len() > 10, "found only {} record roots", roots.len());

    let mut all = Vec::new();
    for dir in &roots {
        files_under(dir, &mut all);
    }
    let files: BTreeMap<PathBuf, String> = all
        .into_iter()
        .filter(|path| path.file_name().is_some_and(|name| name != "PROVENANCE"))
        .map(|path| {
            let shown = shown(&root, &path);
            (normalize(&path), shown)
        })
        .collect();
    assert!(
        files.len() > 400,
        "found only {} fixture files under the record roots",
        files.len()
    );

    let mut provenance = Vec::new();
    files_under(&root.join("crates"), &mut provenance);
    provenance.retain(|path| path.file_name().is_some_and(|name| name == "PROVENANCE"));
    provenance.sort();

    let mut covered = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut findings = Vec::new();
    for path in provenance {
        let record = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", shown(&root, &path)));
        for (index, line) in record.lines().enumerate() {
            let Some((expected, name)) = parse_row(line) else {
                continue;
            };
            let row = Row {
                provenance: path.clone(),
                line: index + 1,
                expected,
                name,
            };
            let Some(target) = candidates(&root, &row)
                .into_iter()
                .find(|candidate| files.contains_key(candidate))
            else {
                // A source in another repository or another crate's
                // fixture tree; its own record checks it.
                continue;
            };
            let record_name = shown(&root, &row.provenance);
            if !seen.insert((row.provenance.clone(), target.clone())) {
                findings.push(format!(
                    "{record_name}:{} names {} more than once",
                    row.line,
                    shown(&root, &target)
                ));
            }
            let bytes =
                fs::read(&target).unwrap_or_else(|e| panic!("read {}: {e}", shown(&root, &target)));
            let actual = sha256_hex(&bytes);
            if actual != row.expected {
                findings.push(format!(
                    "{record_name}:{} records {} for {}, actual SHA-256 is {actual}",
                    row.line,
                    row.expected,
                    shown(&root, &target)
                ));
            }
            covered.insert(target);
        }
    }
    for (path, name) in &files {
        if !covered.contains(path) {
            findings.push(format!("{name} has no SHA-256 row in any PROVENANCE file"));
        }
    }
    assert!(
        findings.is_empty(),
        "fixture provenance is missing or stale (AGENTS.md: source, commit, \
         SHA-256; fixture bytes are never changed just to fit a record):\n{}",
        findings.join("\n")
    );
}

/// SHA-256 of `bytes`, lower-case hex. The crate has no dependencies.
fn sha256_hex(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    fn compress(state: &mut [u32; 8], block: &[u8]) {
        let mut w = [0u32; 64];
        for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*bytes);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (i, k) in K.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(choose)
                .wrapping_add(*k)
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }

    let mut state = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let (blocks, rest) = bytes.as_chunks::<64>();
    for block in blocks {
        compress(&mut state, block);
    }
    let mut tail = [0u8; 128];
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    let tail_len = if rest.len() < 56 { 64 } else { 128 };
    tail[tail_len - 8..tail_len].copy_from_slice(&(bytes.len() as u64 * 8).to_be_bytes());
    for block in tail[..tail_len].as_chunks::<64>().0 {
        compress(&mut state, block);
    }
    state
        .iter()
        .fold(String::with_capacity(64), |mut hex, word| {
            write!(hex, "{word:08x}").expect("writing to a String cannot fail");
            hex
        })
}

#[test]
fn sha256_matches_the_standard_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(&[b'a'; 1000]),
        "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
    );
}

#[test]
fn rows_may_be_comments_and_carry_a_source() {
    let digest = "0".repeat(64);
    assert_eq!(
        parse_row(&format!("  #   {digest}  oracle/a.hex")),
        Some((digest.clone(), "oracle/a.hex".to_owned()))
    );
    assert_eq!(
        parse_row(&format!("{digest}  a.hex  examples/a.hex")),
        Some((digest, "a.hex".to_owned()))
    );
    assert_eq!(parse_row("# SHA-256 of the file:"), None);
    assert_eq!(parse_row(&format!("{}  a.hex", "A".repeat(64))), None);
}
