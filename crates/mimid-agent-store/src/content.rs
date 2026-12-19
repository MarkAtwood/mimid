//! What a received message's content becomes in the store: its body type,
//! the safe file names of its attachments, and its calls to join
//! (docs/design/agent-frontends.md §7.24).
//!
//! # Limitations
//!
//! - Only `text/markdown` is told apart from plain text; every other
//!   single part is plain.
//! - A mention ([`mention_link`], [`mention_links`]) is an inline
//!   Markdown link to a MIMI user URI (mimi-content-10 §5.4) in a
//!   `text/markdown;variant=GFM-MIMI` part. The parser reads no HTML,
//!   autolink, image, reference link, title or code span; it leaves all
//!   other Markdown exactly as it is.
//! - A file name is made safe by character, not by meaning: bidi and
//!   zero-width characters stay, for the front end to render safely.
//! - An inline session part is a call only if it is text: its first line
//!   that is not empty or a `text/uri-list` comment is the URL. Any other
//!   inline session description (SDP, say) is left out.
//! - A call's URL is a link only if it is `https` or `wss` and plain
//!   ASCII ([`is_call_link`]); the check is by characters, not a URL
//!   parser.
//! - A received text past [`MAX_RECEIVED_TEXT_LEN`] is not kept at all,
//!   so a front end can show only that it came and its size (decision
//!   mimid-1wgh.381). agent-core enforces it where the message is
//!   decoded, so only the size is held, in the message and in the
//!   agent's journal until the sync acknowledges it (bead
//!   mimid-hehk.308).

use std::ops::Range;

use mimi_content::{MimiContent, NestedPart, Part};

use crate::record::Call;

/// The media type of a Markdown body carrying MIMI mentions
/// (mimi-content-10 §5.4, §8.3), exposed here for the front ends.
pub use mimi_content::MARKDOWN_CONTENT_TYPE;

/// The longest call URL kept, in octets; a longer one is cut (and then is
/// no link). INVENTED, NOT FROM SPEC.
pub const MAX_CALL_URL_LEN: usize = 2048;

/// The longest call description kept, in characters; a longer one is
/// cut. INVENTED, NOT FROM SPEC.
pub const MAX_CALL_DESCRIPTION_CHARS: usize = 256;

/// The most calls kept of one received message; the rest are left out.
/// INVENTED, NOT FROM SPEC.
pub const MAX_CALLS_PER_MESSAGE: usize = 4;

/// The longest file name kept for a received attachment, in characters;
/// a longer one is cut. INVENTED, NOT FROM SPEC.
pub const MAX_FILENAME_CHARS: usize = 255;

/// The longest received text a message keeps, in octets of its UTF-8.
/// Defined where agent-core decodes a message, which is where it is
/// first enforced (bead mimid-hehk.308), and re-exported here for the
/// store's record (decision mimid-1wgh.381).
pub use mimid_agent_core::MAX_RECEIVED_TEXT_LEN;

/// What a front end shows in place of a received text of `octets` octets
/// that was past [`MAX_RECEIVED_TEXT_LEN`] and not kept: `[message too
/// long to show: N KiB]`, N the size in KiB rounded up (as
/// [`crate::notice::too_long_notice`] rounds its size, decision
/// mimid-1wgh.381). INVENTED, NOT FROM SPEC: the placeholder, decision
/// mimid-1wgh.385.
#[must_use]
pub fn withheld_placeholder(octets: u64) -> String {
    format!("[message too long to show: {} KiB]", octets.div_ceil(1024))
}

/// The file name of a received attachment that has none.
pub const FALLBACK_FILENAME: &str = "attachment";

/// The body type of a stored message, saved as its media type.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[non_exhaustive]
pub enum BodyType {
    /// `text/plain`.
    #[default]
    #[serde(rename = "text/plain")]
    Plain,
    /// `text/markdown`.
    #[serde(rename = "text/markdown")]
    Markdown,
}

/// The body type of received `content`: [`BodyType::Markdown`] for a
/// `text/markdown` single part, [`BodyType::Plain`] otherwise.
#[must_use]
pub fn body_type(content: &MimiContent) -> BodyType {
    match &content.nested_part.part {
        Part::Single { content_type, .. }
            if content_type
                .to_ascii_lowercase()
                .starts_with("text/markdown") =>
        {
            BodyType::Markdown
        }
        _ => BodyType::Plain,
    }
}

/// A mention link of a Markdown body: the text of an inline link whose
/// target is a MIMI user URI (mimi-content-10 §5.4). [`mention_links`]
/// finds these; [`mention_link`] builds one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MentionLink {
    /// The link's label, with GFM backslash escapes resolved.
    pub label: String,
    /// The target user URI, `mimi://<domain>/u/<user>`.
    pub uri: String,
    /// The byte range of the whole `[label](destination)` in the body.
    pub range: Range<usize>,
}

/// `[label](destination)` for a mention of the user `uri`
/// (mimi-content-10 §5.4), with the escaping GFM needs.
///
/// The label's `\`, `[` and `]` are backslash-escaped, and a control
/// character in it becomes a space, so a label cannot leave the link or
/// the line. A destination without whitespace is written bare, as the
/// draft's example writes it, with `\`, `(`, `)`, `<` and `>`
/// backslash-escaped. One with whitespace is written in `<...>` (GFM's
/// pointy-bracket destination), where spaces are allowed, with `\`, `<`
/// and `>` escaped. A control character in the destination becomes a
/// space in either form; bidi and zero-width characters are kept, for a
/// renderer to show safely.
///
/// [`mention_links`] reads the result back to the same label and URI,
/// except for a control character, which has become a space.
#[must_use]
pub fn mention_link(label: &str, uri: &str) -> String {
    let mut out = String::with_capacity(label.len() + uri.len() + 6);
    out.push('[');
    for c in label.chars() {
        match c {
            '\\' | '[' | ']' => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out.push_str("](");
    let pointy = uri.chars().any(|c| c.is_whitespace() || c.is_control());
    if pointy {
        out.push('<');
    }
    for c in uri.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '<' => out.push_str("\\<"),
            '>' => out.push_str("\\>"),
            '(' if !pointy => out.push_str("\\("),
            ')' if !pointy => out.push_str("\\)"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    if pointy {
        out.push('>');
    }
    out.push(')');
    out
}

/// Every inline mention link in `body` (mimi-content-10 §5.4), in order:
/// a `[label](destination)` whose destination is a MIMI user URI
/// (`mimi://<domain>/u/<user>`). `body` is the text of a
/// [`MARKDOWN_CONTENT_TYPE`] part.
///
/// This is a conservative reader, not a Markdown parser. It handles
/// balanced brackets and parentheses, GFM backslash escapes and both a
/// bare destination and one in `<...>`. It does not read images (`![`)
/// as links, titles after a destination, reference links, autolinks,
/// HTML or code spans; any of those leaves the text alone. A link to
/// anything but a user URI is left alone too, as is a malformed link.
///
/// The work is bounded by `body`'s length: brackets and parentheses are
/// matched in one pass, and a link-like construct is stepped over
/// whole, so no nesting of brackets makes the scan quadratic.
#[must_use]
pub fn mention_links(body: &str) -> Vec<MentionLink> {
    let bytes = body.as_bytes();
    let escaped = escaped_chars(bytes);
    let brackets = matching(bytes, &escaped, b'[', b']');
    let parens = matching(bytes, &escaped, b'(', b')');
    let mut found = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if escaped[i] {
            i += 1;
            continue;
        }
        if bytes[i] == b'!' && i + 1 < bytes.len() && bytes[i + 1] == b'[' && !escaped[i + 1] {
            // An image is not a mention, and a link written inside its
            // destination is part of it: step over the whole thing.
            i = match brackets[i + 1] {
                Some(close) => match parens.get(close + 1).copied().flatten() {
                    Some(end) => end + 1,
                    None => close + 1,
                },
                None => i + 2,
            };
            continue;
        }
        if bytes[i] == b'[' {
            match brackets[i] {
                Some(close) => {
                    let (link, end) = mention_at(body, bytes, &escaped, &parens, i, close);
                    found.extend(link);
                    i = end;
                }
                None => i += 1,
            }
            continue;
        }
        i += 1;
    }
    found
}

/// Which bytes are escaped by a GFM backslash: a backslash escapes ASCII
/// punctuation, and only ASCII punctuation. The byte after such an
/// escape is marked; the scanner then does not read it as syntax.
fn escaped_chars(bytes: &[u8]) -> Vec<bool> {
    let mut escaped = vec![false; bytes.len()];
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_punctuation() {
            escaped[i + 1] = true;
            i += 2;
        } else {
            i += 1;
        }
    }
    escaped
}

/// For each unescaped `open`, its matching unescaped `close` in one
/// stack pass; an unmatched one has `None`.
fn matching(bytes: &[u8], escaped: &[bool], open: u8, close: u8) -> Vec<Option<usize>> {
    let mut matched = vec![None; bytes.len()];
    let mut stack = Vec::new();
    for (i, &b) in bytes.iter().enumerate() {
        if escaped[i] {
            continue;
        }
        if b == open {
            stack.push(i);
        } else if b == close
            && let Some(at) = stack.pop()
        {
            matched[at] = Some(i);
        }
    }
    matched
}

/// The mention at `body[open..=close]` (the square brackets), and the
/// byte after the construct to continue scanning at. The construct is
/// consumed whole, whether or not it is a mention, so a malformed one
/// cannot be read again from inside.
fn mention_at(
    body: &str,
    bytes: &[u8],
    escaped: &[bool],
    parens: &[Option<usize>],
    open: usize,
    close: usize,
) -> (Option<MentionLink>, usize) {
    if close + 1 >= bytes.len() || bytes[close + 1] != b'(' {
        return (None, close + 1);
    }
    let destination_open = close + 1;
    let Some(destination_close) = parens[destination_open] else {
        return (None, close + 1);
    };
    let end = destination_close + 1;
    let raw_label = &body[open + 1..close];
    if raw_label.chars().any(char::is_control) {
        return (None, end);
    }
    let Some(uri) = destination(body, bytes, escaped, destination_open, destination_close) else {
        return (None, end);
    };
    // A mention names a user. A room, group, link or anything else is
    // left alone.
    if uri.chars().any(char::is_control) || crate::service::parse_user_uri(&uri).is_none() {
        return (None, end);
    }
    let label = unescape(raw_label);
    (
        Some(MentionLink {
            label,
            uri,
            range: open..end,
        }),
        end,
    )
}

/// The URI of the destination between `(` at `open` and `)` at `close`,
/// with GFM backslash escapes resolved, or `None` for a malformed one or
/// one with a title.
fn destination(
    body: &str,
    bytes: &[u8],
    escaped: &[bool],
    open: usize,
    close: usize,
) -> Option<String> {
    let (start, end) = (open + 1, close);
    if start == end {
        return None;
    }
    // A pointy-bracket destination: `<...>` fills the whole space
    // between the parentheses. Spaces are allowed in it; an unescaped
    // `<` or `>`, a control character, or anything after the closing `>`
    // (a title) is not.
    if bytes[start] == b'<' {
        if end - start < 2 || bytes[end - 1] != b'>' || escaped[end - 1] {
            return None;
        }
        let inner = start + 1..end - 1;
        for (offset, c) in body[inner.clone()].char_indices() {
            let i = inner.start + offset;
            if c.is_control() || ((c == '<' || c == '>') && !escaped[i]) {
                return None;
            }
        }
        return Some(unescape(&body[inner]));
    }
    // A bare destination: no whitespace, control, `<` or `>` unless
    // escaped (and GFM escapes only punctuation, so an escaped space is
    // still whitespace). Parentheses are balanced by the caller's
    // matching. A space before the `)` would be a title, so it is
    // refused here.
    for (offset, c) in body[start..end].char_indices() {
        let i = start + offset;
        if c.is_whitespace() || c.is_control() || ((c == '<' || c == '>') && !escaped[i]) {
            return None;
        }
    }
    Some(unescape(&body[start..end]))
}

/// `text` with GFM backslash escapes of ASCII punctuation resolved.
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\'
            && let Some(&next) = chars.peek()
            && next.is_ascii_punctuation()
        {
            out.push(next);
            chars.next();
        } else {
            out.push(c);
        }
    }
    out
}

/// A received attachment's file name as an Attachment may carry it
/// (draft-atwood-jmap-chat-00 §Attachment: no `/`, `\` or null): those
/// and other control characters become `_`, it is cut to
/// [`MAX_FILENAME_CHARS`], and an empty one is [`FALLBACK_FILENAME`].
#[must_use]
pub fn safe_filename(name: &str) -> String {
    let safe: String = name
        .chars()
        .take(MAX_FILENAME_CHARS)
        .map(|c| {
            if c == '/' || c == '\\' || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    if safe.trim().is_empty() {
        FALLBACK_FILENAME.to_owned()
    } else {
        safe
    }
}

/// The call that session part `part` names (mimi-content-10 §5.10), or
/// `None` for a part that is not of disposition `session`, or an inline
/// one that is not text or names no URL. Nothing is fetched.
#[must_use]
pub fn call_of(part: &NestedPart) -> Option<Call> {
    if part.disposition != mimi_content::Disposition::SESSION {
        return None;
    }
    let (url, description, expires) = match &part.part {
        Part::External(external) => (
            external.url.clone(),
            external.description.clone(),
            (external.expires != 0).then_some(external.expires),
        ),
        Part::Single {
            content_type,
            content,
        } if content_type.to_ascii_lowercase().starts_with("text/") => {
            let text = String::from_utf8_lossy(content);
            let url = text
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty() && !line.starts_with('#'))?
                .to_owned();
            (url, String::new(), None)
        }
        _ => return None,
    };
    if url.is_empty() {
        return None;
    }
    Some(Call {
        url: cut_to_octets(url, MAX_CALL_URL_LEN),
        description: description
            .chars()
            .take(MAX_CALL_DESCRIPTION_CHARS)
            .collect(),
        expires,
    })
}

/// `text` cut to at most `max` octets, on a character boundary.
fn cut_to_octets(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// Whether call URL `url` may be shown as a link
/// (docs/design/agent-frontends.md §7.24): its scheme is `https` or `wss`
/// (in any case), a host follows `//`, and it is printable ASCII with no
/// space, at most [`MAX_CALL_URL_LEN`] octets. Anything else is shown as
/// text and never opened.
#[must_use]
pub fn is_call_link(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    (scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss"))
        && !host.is_empty()
        && !host.starts_with(':')
        && url.len() <= MAX_CALL_URL_LEN
        && url.bytes().all(|b| b.is_ascii_graphic())
}

/// `text` as octets, if it is lowercase hex of whole octets.
pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    let digits = text.as_bytes();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    let value = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    digits
        .chunks(2)
        .map(|pair| Some(value(pair[0])? << 4 | value(pair[1])?))
        .collect()
}

/// The most octets of extension values a message keeps
/// ([`crate::record::Message::extensions`]); past it the extensions in
/// key order that do not fit are left out. INVENTED, NOT FROM SPEC.
pub const MAX_KEPT_EXTENSION_LEN: usize = 4096;

/// The extensions of `extensions` beside `senderUri` and `roomUri`, as a
/// message keeps them: in key order, at most [`MAX_KEPT_EXTENSION_LEN`]
/// octets of values; the second item is how many were left out.
pub(crate) fn kept_extensions(
    extensions: &mimi_content::Extensions,
) -> (Vec<crate::record::Extension>, usize) {
    let mut kept = Vec::new();
    let (mut size, mut left) = (0usize, 0usize);
    for (key, value) in &extensions.other {
        let len = value.as_bytes().len();
        if size + len > MAX_KEPT_EXTENSION_LEN {
            left += 1;
            continue;
        }
        size += len;
        kept.push(crate::record::Extension {
            name: crate::record::ExtensionName::of(key),
            value: crate::blobs::hex(value.as_bytes()),
        });
    }
    (kept, left)
}

/// The extensions of a record as the agent sends them again; one whose
/// value is no longer one CBOR item (a hand-edited database) is left out.
pub(crate) fn sent_extensions(
    extensions: &[crate::record::Extension],
) -> std::collections::BTreeMap<mimi_content::ExtensionKey, mimi_content::RawValue> {
    extensions
        .iter()
        .filter_map(|e| {
            let value = mimi_content::RawValue::new(&e.octets()?).ok()?;
            Some((e.name.key(), value))
        })
        .collect()
}

/// The `mimid-on-behalf-of` value `value` (a CBOR map, docs/design/
/// marmot-bridge.md §3.2) read: `uri` must be text; `name` and `src` are
/// kept when text. `None` for anything else.
pub(crate) fn on_behalf_of(value: &[u8]) -> Option<crate::record::OnBehalfOf> {
    use mimi_content::minicbor::Decoder;
    use mimi_content::minicbor::data::Type;
    let mut d = Decoder::new(value);
    let entries = d.map().ok()??;
    let (mut uri, mut name, mut src) = (None, None, None);
    for _ in 0..entries {
        if d.datatype().ok()? != Type::String {
            d.skip().ok()?;
            d.skip().ok()?;
            continue;
        }
        let key = d.str().ok()?.to_owned();
        let text = if d.datatype().ok()? == Type::String {
            Some(d.str().ok()?.to_owned())
        } else {
            d.skip().ok()?;
            None
        };
        match key.as_str() {
            "uri" => uri = text,
            "name" => name = text,
            "src" => src = text,
            _ => {}
        }
    }
    Some(crate::record::OnBehalfOf {
        uri: uri?,
        name,
        src,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mimi_content::{Disposition, ExternalPart};

    fn single(content_type: &str) -> MimiContent {
        MimiContent {
            salt: [0; 16],
            replaces: None,
            topic_id: Vec::new(),
            expires: None,
            in_reply_to: None,
            mimi_extensions: mimi_content::Extensions::default(),
            nested_part: NestedPart {
                disposition: Disposition::RENDER,
                language: String::new(),
                part: Part::Single {
                    content_type: content_type.to_owned(),
                    content: Vec::new(),
                },
            },
        }
    }

    /// Oracle: mimi-content-10 §8.3's media type, and the draft's
    /// `text/markdown` examples, are the Markdown body type; every other
    /// single part stays plain.
    #[test]
    fn a_gfm_mimi_part_is_a_markdown_body() {
        assert_eq!(
            body_type(&single(MARKDOWN_CONTENT_TYPE)),
            BodyType::Markdown
        );
        assert_eq!(body_type(&single("text/markdown")), BodyType::Markdown);
        assert_eq!(body_type(&single("text/plain")), BodyType::Plain);
        assert_eq!(body_type(&single("text/html")), BodyType::Plain);
    }

    fn external(url: &str, description: &str, expires: u32) -> NestedPart {
        NestedPart {
            disposition: Disposition::SESSION,
            language: String::new(),
            part: Part::External(ExternalPart {
                content_type: String::new(),
                url: url.to_owned(),
                expires,
                size: 0,
                enc_alg: 0,
                key: Vec::new(),
                nonce: Vec::new(),
                aad: Vec::new(),
                hash_alg: 0,
                content_hash: Vec::new(),
                description: description.to_owned(),
                filename: String::new(),
            }),
        }
    }

    /// Oracle: mimi-content-10 §5.10's example part.
    #[test]
    fn the_conferencing_example_is_a_call() {
        let part = external(
            "https://example.com/join/12345",
            "Join the Foo 118 conference",
            0,
        );
        let call = call_of(&part).unwrap();
        assert_eq!(
            call,
            Call {
                url: "https://example.com/join/12345".to_owned(),
                description: "Join the Foo 118 conference".to_owned(),
                expires: None,
            }
        );
        assert!(call.is_link());
        assert_eq!(
            call_of(&external("wss://x.example/r", "", 7))
                .unwrap()
                .expires,
            Some(7)
        );
        // Another disposition is no call.
        let mut attachment = part.clone();
        attachment.disposition = Disposition::ATTACHMENT;
        assert_eq!(call_of(&attachment), None);
        assert_eq!(call_of(&external("", "x", 0)), None);
    }

    /// Oracle: RFC 2483 §5 `text/uri-list`: `#` lines are comments.
    #[test]
    fn an_inline_session_part_is_a_call_if_it_is_text() {
        let inline = |content_type: &str, content: &[u8]| NestedPart {
            disposition: Disposition::SESSION,
            language: String::new(),
            part: Part::Single {
                content_type: content_type.to_owned(),
                content: content.to_vec(),
            },
        };
        let call = call_of(&inline(
            "text/uri-list",
            b"# the call\r\nhttps://example.com/join/12345\r\nhttps://other.example/\r\n",
        ))
        .unwrap();
        assert_eq!(call.url, "https://example.com/join/12345");
        assert_eq!(call.description, "");
        assert_eq!(
            call_of(&inline("text/plain", b"  sip:alice@example.com \n"))
                .unwrap()
                .url,
            "sip:alice@example.com"
        );
        assert_eq!(call_of(&inline("application/sdp", b"v=0\r\n")), None);
        assert_eq!(call_of(&inline("text/plain", b"\n# only\n")), None);
    }

    #[test]
    fn only_plain_https_and_wss_urls_are_links() {
        for link in [
            "https://example.com/join/12345",
            "HTTPS://example.com",
            "wss://example.com:8443/room?x=1#y",
            "https://user@example.com/",
        ] {
            assert!(is_call_link(link), "{link}");
        }
        for text in [
            "http://example.com/join",
            "sip:alice@example.com",
            "tel:+15555550100",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https:example.com",
            "https://",
            "https:///path",
            "https://:443/",
            "https://example.com/a b",
            "https://example.com/\r\nPRIVMSG #x :hi",
            "https://ex\u{0430}mple.com/",
            "https://example.com/\u{202e}",
            "",
        ] {
            assert!(!is_call_link(text), "{text:?}");
        }
        let long = format!("https://example.com/{}", "a".repeat(MAX_CALL_URL_LEN));
        assert!(!is_call_link(&long));
    }

    /// Oracle: docs/design/agent-frontends.md §7.24, written out by hand.
    #[test]
    fn calls_as_text() {
        let call = |url: &str, description: &str| Call {
            url: url.to_owned(),
            description: description.to_owned(),
            expires: None,
        };
        assert_eq!(
            call(
                "https://example.com/join/12345",
                "Join the Foo 118 conference"
            )
            .text(),
            "call: Join the Foo 118 conference <https://example.com/join/12345>"
        );
        assert_eq!(
            call("wss://example.com/r", "").text(),
            "call: <wss://example.com/r>"
        );
        assert_eq!(
            call("sip:alice@example.com", "Ring me").text(),
            "call: Ring me (not a web link: sip:alice@example.com)"
        );
        // One line, whatever the peer sent.
        assert_eq!(
            call("http://x\r\nQUIT", "a\nb\u{1}").text(),
            "call: a b (not a web link: http://x  QUIT)"
        );
    }

    #[test]
    fn received_calls_are_cut_to_the_limits() {
        let url = format!("https://example.com/{}", "\u{e9}".repeat(MAX_CALL_URL_LEN));
        let description = "d".repeat(MAX_CALL_DESCRIPTION_CHARS + 1);
        let call = call_of(&external(&url, &description, 0)).unwrap();
        assert!(call.url.len() <= MAX_CALL_URL_LEN);
        assert!(url.starts_with(&call.url));
        assert_eq!(call.description.chars().count(), MAX_CALL_DESCRIPTION_CHARS);
    }

    #[test]
    fn received_file_names_are_made_safe() {
        assert_eq!(safe_filename("report.pdf"), "report.pdf");
        assert_eq!(safe_filename("../../etc/passwd"), ".._.._etc_passwd");
        assert_eq!(safe_filename("a\\b\0c\nd"), "a_b_c_d");
        assert_eq!(safe_filename(""), FALLBACK_FILENAME);
        assert_eq!(safe_filename("   "), FALLBACK_FILENAME);
        // Bidi and zero-width characters are the client's to render
        // safely; they are not control characters (Cc) and stay.
        assert_eq!(safe_filename("a\u{202e}b\u{200b}"), "a\u{202e}b\u{200b}");
        let long = "\u{e9}".repeat(MAX_FILENAME_CHARS + 10);
        assert_eq!(safe_filename(&long).chars().count(), MAX_FILENAME_CHARS);
    }

    /// Oracle: docs/design/marmot-bridge.md §3.2, the value
    /// `{"uri": ..., "name": ... / null, "src": ...}`, encoded by hand in
    /// RFC 8949 §4.2.1 deterministic order (shorter keys first).
    #[test]
    fn on_behalf_of_reads_the_bridge_map() {
        // a3 63 "src" 64 "abcd" 63 "uri" 6c "nostr:npub1x" 64 "name" 63 "Bob"
        let bob = hex::decode(concat!(
            "a3",
            "63737263",
            "6461626364",
            "63757269",
            "6c6e6f7374723a6e70756231",
            "78",
            "646e616d65",
            "63426f62"
        ));
        let bob = on_behalf_of(&bob).unwrap();
        assert_eq!(bob.uri, "nostr:npub1x");
        assert_eq!(bob.name.as_deref(), Some("Bob"));
        assert_eq!(bob.src.as_deref(), Some("abcd"));
        // name null, an unknown key and an integer key: skipped.
        let other = hex::decode(concat!(
            "a4",
            "01",
            "02",
            "63757269",
            "61",
            "75",
            "646e616d65",
            "f6",
            "65657874726101",
        ));
        let other = on_behalf_of(&other).unwrap();
        assert_eq!(
            (other.uri.as_str(), other.name, other.src),
            ("u", None, None)
        );
        // No uri, or not a map: none.
        assert!(on_behalf_of(&hex::decode("a0")).is_none());
        assert!(on_behalf_of(&hex::decode("6175")).is_none());
        assert!(on_behalf_of(&[]).is_none());
    }

    /// The placeholder rounds the size up, as the notice does, so one octet
    /// past the limit never reads as at it (decision mimid-1wgh.381).
    #[test]
    fn a_withheld_placeholder_names_the_size_in_kib() {
        assert_eq!(
            withheld_placeholder(MAX_RECEIVED_TEXT_LEN as u64 + 1),
            "[message too long to show: 257 KiB]"
        );
        assert_eq!(
            withheld_placeholder(MAX_RECEIVED_TEXT_LEN as u64),
            "[message too long to show: 256 KiB]"
        );
        assert_eq!(withheld_placeholder(1), "[message too long to show: 1 KiB]");
    }

    #[test]
    fn a_mention_link_is_built_escaped_and_read_back() {
        let label = "[@Alice] \\ Smith";
        let uri = "mimi://example.com/u/alice(smith)\\x";
        let link = mention_link(label, uri);
        assert_eq!(
            link,
            r"[\[@Alice\] \\ Smith](mimi://example.com/u/alice\(smith\)\\x)"
        );
        let found = mention_links(&link);
        assert_eq!(found.len(), 1, "{link}");
        assert_eq!(found[0].label, label);
        assert_eq!(found[0].uri, uri);
        assert_eq!(found[0].range, 0..link.len());

        // A destination with whitespace uses GFM's pointy brackets, in
        // which a space is allowed, and comes back the same.
        let uri = "mimi://example.com/u/alice smith";
        let link = mention_link("Alice Smith", uri);
        assert!(link.starts_with("[Alice Smith](<"), "{link}");
        let found = mention_links(&link);
        assert_eq!(found.len(), 1, "{link}");
        assert_eq!(found[0].label, "Alice Smith");
        assert_eq!(found[0].uri, uri);
        assert_eq!(found[0].range, 0..link.len());
    }

    /// Oracle: mimi-content-10 §5.4's example label and target.
    #[test]
    fn the_drafts_mention_example_is_read() {
        let body = "Kudos to [@Alice Smith](mimi://example.com/u/alice-smith) \
                    for making the release happen!";
        let found = mention_links(body);
        assert_eq!(
            found,
            [MentionLink {
                label: "@Alice Smith".to_owned(),
                uri: "mimi://example.com/u/alice-smith".to_owned(),
                range: body.find('[').unwrap()..body.find(") for").unwrap() + 1,
            }]
        );
    }

    #[test]
    fn mention_links_keep_balanced_brackets_and_parens_and_escapes() {
        let body = "[a [b] c](mimi://example.com/u/a(b)c) and \
                    [a \\[b\\] \\\\](<mimi://example.com/u/a b>)";
        let found = mention_links(body);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].label, "a [b] c");
        assert_eq!(found[0].uri, "mimi://example.com/u/a(b)c");
        assert_eq!(
            &body[found[0].range.clone()],
            "[a [b] c](mimi://example.com/u/a(b)c)"
        );
        assert_eq!(found[1].label, "a [b] \\");
        assert_eq!(found[1].uri, "mimi://example.com/u/a b");
        assert_eq!(
            &body[found[1].range.clone()],
            "[a \\[b\\] \\\\](<mimi://example.com/u/a b>)"
        );
    }

    #[test]
    fn a_mention_link_is_never_an_image_a_title_or_another_target() {
        for body in [
            "![a](mimi://example.com/u/a)",
            "[a](mimi://example.com/u/a \"title\")",
            "[a](<mimi://example.com/u/a> \"title\")",
            "[a](mimi://example.com/r/room)",
            "[a](https://example.com/u/a)",
            "[a] (mimi://example.com/u/a)",
            "[a](mimi://example.com/u/a b)",
            "[a](mimi://example.com/u/a",
        ] {
            assert!(mention_links(body).is_empty(), "{body:?}");
        }
    }

    #[test]
    fn hostile_text_does_not_panic_or_make_a_mention() {
        let bodies = [
            "[a\r\nb](mimi://example.com/u/a)",
            "[a\0b](mimi://example.com/u/a)",
            "[a](mimi://example.com/u/a\r\nb)",
            "[a](mimi://example.com/u/a\0b)",
            "[a](mimi://example.com/u/a\u{202e}b\u{200b})",
            &format!("[{}](mimi://example.com/u/a)", "[".repeat(10_000)),
            &format!(
                "{}{}(mimi://example.com/u/a)",
                "[".repeat(10_000),
                "]".repeat(10_000)
            ),
        ];
        for body in bodies {
            let _ = mention_links(body);
        }
        // Bidi and zero-width characters are not control characters: they
        // stay in the label and URI for the front end to render safely.
        let body = "[@a\u{202e}b\u{200b}](mimi://example.com/u/a\u{202e}b\u{200b})";
        let found = mention_links(body);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].label, "@a\u{202e}b\u{200b}");
        assert_eq!(found[0].uri, "mimi://example.com/u/a\u{202e}b\u{200b}");
    }

    /// The builder's output never carries a control character into a
    /// line, and a label or URI with one comes back with a space.
    #[test]
    fn building_a_mention_makes_it_safe_for_one_line() {
        let link = mention_link("a\r\nb\0c", "mimi://example.com/u/a\r\nb\0c");
        assert!(!link.contains(['\r', '\n', '\0']), "{link:?}");
        let found = mention_links(&link);
        assert_eq!(found.len(), 1, "{link}");
        assert_eq!(found[0].label, "a  b c");
        assert_eq!(found[0].uri, "mimi://example.com/u/a  b c");
    }

    mod hex {
        pub(super) fn decode(text: &str) -> Vec<u8> {
            super::super::unhex(text).unwrap()
        }
    }
}
