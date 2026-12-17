//! Tests of the C client library of the front-end protocol
//! (`clients/c`, libmimidfe; bead mimid-wmdj.1.8; decision
//! mimid-1wgh.271) against the Rust codec, mimid-frontend.
//!
//! The build script compiles the library and four programs with the cc
//! crate, warnings as errors and under AddressSanitizer and
//! UndefinedBehaviorSanitizer where the compiler has them. The tests run
//! the programs as child processes: no C is linked into Rust, and there is
//! no FFI and no `unsafe`.
//!
//! - `mfe-tool` decodes, re-encodes and dumps frames, cuts byte streams
//!   into frames, builds requests and prints the C limits. This crate
//!   writes the same dump from the Rust decoder ([`dump_agent`],
//!   [`dump_front_end`], [`refusal`]; a History page read with
//!   `mfe_history_page`, [`rust_history_says`]), so each test compares
//!   two strings.
//! - `mfe-live` is a front end against a running agent (tests/live.rs).
//! - `mfe-allocfail` fails one allocation of a connection's at a time
//!   (tests/conn.rs).
//! - `mfe-zero` checks, at -O2, that buffers holding the hello's
//!   credential are zero when freed (tests/zero.rs).
//!
//! tests/portability.rs compiles the library again as for a target
//! without POSIX (`MFE_HAVE_FD` 0), with the build's compiler and with a
//! MinGW cross compiler where one is on `PATH`.
//!
//! # Limitations
//!
//! - The C compiler is the cc crate's: `CC` picks another. A compiler
//!   with no sanitizers runs the tests without them, which every test
//!   run says ([`SANITIZERS`]) and the build warns about.
//! - `mfe-zero` runs only where the linker can wrap the allocator's
//!   symbols (`--wrap`). The build probes for that and elsewhere runs a
//!   program that says it skipped, so the zeroing check is not evidence
//!   there.
//! - The dump compares what both decoders read and the whole map; it
//!   does not compare the C library's API beyond what `mfe-tool` prints.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Stdio};

use mimid_frontend::cbor::{self, Value};
use mimid_frontend::result::{AnswerResult, HistoryEntry, HistoryPage};
use mimid_frontend::{
    AgentMessage, Answer, Change, DecodeError, FrontEndMessage, MessageError, RecordEntry,
    RecordStub,
};

/// The test program built from clients/c/tests/mfe_tool.c.
pub const TOOL: &str = env!("MFE_TOOL");

/// The live front end built from clients/c/tests/mfe_live.c.
pub const LIVE: &str = env!("MFE_LIVE");

/// The program built from clients/c/tests/mfe_allocfail.c, linked with a
/// build of the library whose allocations it fails one at a time.
pub const ALLOCFAIL: &str = env!("MFE_ALLOCFAIL");

/// The program built from clients/c/tests/mfe_zero.c at -O2, linked with a
/// build of the library whose allocator checks that a buffer is zero when
/// it is freed while holding the credential. It says so and skips where
/// the linker cannot wrap the allocator.
pub const ZERO: &str = env!("MFE_ZERO");

/// The sanitizers the programs were built with, as the build found them.
pub const SANITIZERS: &str = env!("MFE_SANITIZERS");

/// The `ASAN_OPTIONS` the programs run with.
pub const ASAN_OPTIONS: &str = env!("MFE_ASAN_OPTIONS");

/// A command for `program` with the sanitizers' environment.
#[must_use]
pub fn command(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env("ASAN_OPTIONS", ASAN_OPTIONS)
        .env("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1");
    command
}

/// Runs `mfe-tool` with `args` and `input` on stdin, and returns its
/// stdout; panics if it fails or writes to stderr (a sanitizer report).
#[must_use]
pub fn tool(args: &[&str], input: &[u8]) -> String {
    eprintln!("mfe-tool {args:?}; sanitizers: {SANITIZERS}");
    let mut child = command(TOOL)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("mfe-tool starts");
    let mut stdin = child.stdin.take().expect("a stdin pipe");
    let input = input.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output().expect("mfe-tool runs");
    writer
        .join()
        .expect("the writer thread")
        .expect("stdin written");
    let stdout = String::from_utf8(output.stdout).expect("mfe-tool writes UTF-8");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stderr.is_empty(),
        "mfe-tool {args:?}: {}\nstderr:\n{stderr}\nstdout:\n{stdout}",
        output.status
    );
    stdout
}

/// The bytes of a hand-encoded fixture: hex digits, whitespace ignored,
/// `;` to the end of a line a comment.
#[must_use]
pub fn hex_fixture(text: &str) -> Vec<u8> {
    let digits: String = text
        .lines()
        .map(|line| line.split(';').next().unwrap_or(""))
        .collect::<String>()
        .split_whitespace()
        .collect();
    assert!(
        digits.len().is_multiple_of(2),
        "an odd number of hex digits"
    );
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).expect("hex digits"))
        .collect()
}

/// Lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Text as the dump writes it: printable ASCII but `"` and `\` as it is,
/// every other octet as `\xHH`.
#[must_use]
pub fn quoted(bytes: &[u8]) -> String {
    let mut s = String::from("\"");
    for &b in bytes {
        if (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\' {
            s.push(char::from(b));
        } else {
            let _ = write!(s, "\\x{b:02x}");
        }
    }
    s.push('"');
    s
}

/// A value as the dump writes it (mfe_tool.c `diag`).
#[must_use]
pub fn diag(value: &Value) -> String {
    match value {
        Value::Uint(n) => n.to_string(),
        Value::Nint(n) => format!("-1-{n}"),
        Value::Bytes(b) => format!("h'{}'", hex(b)),
        Value::Text(t) => quoted(t.as_bytes()),
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(diag).collect::<Vec<_>>().join(", ")
        ),
        Value::Map(entries) => format!(
            "{{{}}}",
            entries
                .iter()
                .map(|(k, v)| format!("{}: {}", diag(k), diag(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_owned(),
    }
}

fn tail(out: &mut String, extra: usize, encoded: &[u8]) {
    let value = cbor::decode(encoded).expect("the Rust encoder's own output decodes");
    let _ = writeln!(out, "extra {extra}\nvalue {}", diag(&value));
    let _ = writeln!(out, "reencoded {}", hex(encoded));
}

/// What `mfe-tool decode agent` prints for a message the Rust decoder
/// read, from the typed message.
#[must_use]
pub fn dump_agent(message: &AgentMessage) -> String {
    let mut out = String::new();
    let o = &mut out;
    let extra = match message {
        AgentMessage::Hello(m) => {
            let _ = writeln!(
                o,
                "type AgentHello\nv {}\nboot {}\nuser {}",
                m.v,
                hex(&m.boot),
                quoted(m.user.as_bytes())
            );
            m.extra.len()
        }
        AgentMessage::Records(m) => {
            let _ = writeln!(o, "type Records\nid {}\nrecords {}", m.id, m.records.len());
            for entry in &m.records {
                let _ = match entry {
                    RecordEntry::Record(r) => writeln!(
                        o,
                        "record {} {}",
                        r.record_type.name(),
                        diag(r.record.value())
                    ),
                    RecordEntry::Stub(s) => writeln!(o, "{}", stub_line(s)),
                    other => panic!("an entry this crate does not know: {other:?}"),
                };
            }
            m.extra.len()
        }
        AgentMessage::Loaded(m) => {
            let _ = writeln!(o, "type Loaded\nid {}\nseq {}", m.id, m.seq);
            m.extra.len()
        }
        AgentMessage::Changed(m) => {
            let _ = writeln!(o, "type Changed\nseq {}\nchange {}", m.seq, m.change.name());
            if let Some(key) = change_key(&m.change) {
                let _ = writeln!(o, "key {}", quoted(key.as_bytes()));
            }
            let record = m
                .record
                .as_ref()
                .map_or_else(|| "none".to_owned(), |r| diag(r.value()));
            let _ = writeln!(o, "record {record}");
            let _ = match &m.stub {
                Some(s) => writeln!(o, "{}", stub_line(s)),
                None => writeln!(o, "stub none"),
            };
            m.extra.len()
        }
        AgentMessage::TooOld(m) => {
            let _ = writeln!(o, "type TooOld\nid {}", m.id);
            m.extra.len()
        }
        AgentMessage::Answer(m) => {
            let result = m
                .result
                .as_ref()
                .map_or_else(|| "none".to_owned(), |r| diag(r.value()));
            let _ = writeln!(o, "type Answer\nid {}\nresult {result}", m.id);
            m.extra.len()
        }
        AgentMessage::Error(m) => {
            let _ = writeln!(o, "type Error");
            if let Some(id) = m.id {
                let _ = writeln!(o, "id {id}");
            }
            let text = m
                .text
                .as_ref()
                .map_or_else(|| "none".to_owned(), |t| quoted(t.as_bytes()));
            let _ = writeln!(o, "code {}\ntext {text}", m.code.name());
            if let Some(capability) = &m.capability {
                let _ = writeln!(o, "capability {}", quoted(capability.as_bytes()));
            }
            if m.hub {
                let _ = writeln!(o, "hub");
            }
            m.extra.len()
        }
        AgentMessage::CredentialRevoked(m) => {
            let _ = writeln!(o, "type CredentialRevoked\ncredential {}", m.credential);
            m.extra.len()
        }
        other => panic!("a message this crate does not know: {other:?}"),
    };
    tail(&mut out, extra, &message.encode());
    out
}

/// A stub as the dump writes it (mfe_tool.c `dump_stub`, which reads it
/// through the library's `mfe_stub_entry`).
fn stub_line(s: &RecordStub) -> String {
    let room = s
        .room
        .as_ref()
        .map_or_else(|| "none".to_owned(), |r| quoted(r.as_bytes()));
    format!(
        "stub {} key {} size {} room {room}",
        s.record_type.name(),
        quoted(s.key.as_bytes()),
        s.size
    )
}

/// The key the C library gives a `Changed`: the record's, or the room's
/// for a call signal.
fn change_key(change: &Change) -> Option<&str> {
    match change {
        Change::PersonAdded(k)
        | Change::PersonChanged(k)
        | Change::PersonForgotten(k)
        | Change::ClientAdded(k)
        | Change::ClientChanged(k)
        | Change::ClientForgotten(k)
        | Change::RoomAdded(k)
        | Change::RoomChanged(k)
        | Change::RoomLeft(k)
        | Change::SystemChatAdded(k)
        | Change::MessageAdded(k)
        | Change::MessageChanged(k)
        | Change::MessageDeleted(k)
        | Change::MessageExpired(k)
        | Change::BanAdded(k)
        | Change::BanChanged(k)
        | Change::BanLifted(k)
        | Change::ReadPositionMoved(k)
        | Change::ReadPositionForgotten(k)
        | Change::RoomForgotten { key: k, .. }
        | Change::SystemChatForgotten { key: k, .. }
        | Change::CallSignal { room: k, .. }
        | Change::CatalogueChanged(k) => Some(k),
        Change::InvitePending(_) | Change::InviteGone(_) => None,
        other => panic!("a change this crate does not know: {other:?}"),
    }
}

/// What `mfe-tool decode front` prints for a message the Rust decoder
/// read.
#[must_use]
pub fn dump_front_end(message: &FrontEndMessage) -> String {
    let mut out = String::new();
    let extra = match message {
        FrontEndMessage::Hello(h) => {
            let _ = writeln!(out, "type FrontEndHello\nv {}", h.v);
            h.extra.len()
        }
        FrontEndMessage::Request(r) => {
            let _ = writeln!(out, "type Request\nid {}\nop {}", r.id, r.op.name());
            r.extra.len()
        }
    };
    tail(&mut out, extra, &message.encode());
    out
}

/// What `mfe-tool` prints for a refusal: the Rust `DecodeError`'s Debug
/// form, and the id read before it.
#[must_use]
pub fn refusal(error: &MessageError) -> String {
    refusal_of(&error.error, error.id)
}

/// [`refusal`] of `error`, with the id `id`.
fn refusal_of(error: &DecodeError, id: Option<u64>) -> String {
    let id = id.map_or_else(|| "none".to_owned(), |id| id.to_string());
    let shown = match error {
        DecodeError::UnknownType(t) => match cut(t) {
            Some(c) => format!("UnknownType({c:?}...)"),
            None => format!("{error:?}"),
        },
        DecodeError::UnknownValue { member, value } => match cut(value) {
            Some(c) => format!("UnknownValue {{ member: {member:?}, value: {c:?}... }}"),
            None => format!("{error:?}"),
        },
        other => format!("{other:?}"),
    };
    format!("error {shown}\nid {id}\n")
}

/// What `mfe-tool history` prints for an `Answer` to `History`, read by
/// the Rust decoder as a [`HistoryPage`]: each message an image or a
/// stub, then `more`; or the refusal, of the frame or of the page.
#[must_use]
pub fn rust_history_says(body: &[u8]) -> String {
    let answer = match AgentMessage::decode(body) {
        Ok(AgentMessage::Answer(Answer {
            result: Some(result),
            ..
        })) => result,
        Ok(_) => return "not an Answer with a result\n".to_owned(),
        Err(e) => return refusal(&e),
    };
    let page = match HistoryPage::from_payload(answer) {
        Ok(page) => page,
        Err(e) => return refusal_of(&e, None),
    };
    let mut out = format!("messages {}\n", page.messages.len());
    for entry in &page.messages {
        let _ = match entry {
            HistoryEntry::Message(image) => writeln!(out, "message {}", diag(image.value())),
            HistoryEntry::Stub(s) => writeln!(out, "{}", stub_line(s)),
            other => panic!("an entry this crate does not know: {other:?}"),
        };
    }
    let _ = writeln!(out, "more {}", page.more);
    out
}

/// Requires the C library's `mfe_history_page`, by one run of `mfe-tool
/// history`, to say of each `Answer` body what [`rust_history_says`]
/// does, naming the first case that differs.
pub fn agree_history(cases: &[(&str, Vec<u8>)]) {
    let mut input = Vec::new();
    for (_, body) in cases {
        input.push(b'a');
        let len = u32::try_from(body.len()).expect("a body under 4 GiB");
        input.extend(len.to_be_bytes());
        input.extend(body);
    }
    let out = tool(&["history"], &input);
    let mut answers = Vec::new();
    let mut current = String::new();
    for line in out.lines() {
        if line == "end" {
            answers.push(std::mem::take(&mut current));
        } else {
            current.push_str(line);
            current.push('\n');
        }
    }
    assert_eq!(answers.len(), cases.len(), "one answer per case:\n{out}");
    for ((name, body), c) in cases.iter().zip(answers) {
        assert_eq!(c, rust_history_says(body), "case {name}");
    }
}

/// The most octets of a refused value the C library keeps
/// (`MFE_ERROR_VALUE_MAX`): it cuts a longer one at a character boundary
/// and says so with `...`.
pub const ERROR_VALUE_MAX: usize = 128;

fn cut(value: &str) -> Option<&str> {
    if value.len() <= ERROR_VALUE_MAX {
        return None;
    }
    let mut n = ERROR_VALUE_MAX;
    while !value.is_char_boundary(n) {
        n -= 1;
    }
    Some(&value[..n])
}

/// Which end sent a frame body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The agent: `AgentMessage`, `mfe-tool decode agent`.
    Agent,
    /// A front end: `FrontEndMessage`, `mfe-tool decode front`.
    FrontEnd,
}

/// What the Rust decoder makes of `body`, as `mfe-tool` would print it.
#[must_use]
pub fn rust_says(end: End, body: &[u8]) -> String {
    match end {
        End::Agent => match AgentMessage::decode(body) {
            Ok(m) => dump_agent(&m),
            Err(e) => refusal(&e),
        },
        End::FrontEnd => match FrontEndMessage::decode(body) {
            Ok(m) => dump_front_end(&m),
            Err(e) => refusal(&e),
        },
    }
}

/// What the C decoder makes of each body, by one run of `mfe-tool batch`.
#[must_use]
pub fn c_says(cases: &[(End, Vec<u8>)]) -> Vec<String> {
    let mut input = Vec::new();
    for (end, body) in cases {
        input.push(match end {
            End::Agent => b'a',
            End::FrontEnd => b'f',
        });
        let len = u32::try_from(body.len()).expect("a body under 4 GiB");
        input.extend(len.to_be_bytes());
        input.extend(body);
    }
    let out = tool(&["batch"], &input);
    let mut answers = Vec::new();
    let mut current = String::new();
    for line in out.lines() {
        if line == "end" {
            answers.push(std::mem::take(&mut current));
        } else {
            current.push_str(line);
            current.push('\n');
        }
    }
    assert_eq!(answers.len(), cases.len(), "one answer per case:\n{out}");
    answers
}

/// Requires the C decoder to say what the Rust decoder says of every
/// case, naming the first case that differs.
pub fn agree(cases: &[(&str, End, Vec<u8>)]) {
    let bodies: Vec<(End, Vec<u8>)> = cases.iter().map(|(_, e, b)| (*e, b.clone())).collect();
    let c = c_says(&bodies);
    for ((name, end, body), c) in cases.iter().zip(c) {
        assert_eq!(c, rust_says(*end, body), "case {name} ({end:?})");
    }
}
