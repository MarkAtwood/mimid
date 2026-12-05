//! Room URIs in a received message's text (docs/design/room-catalogue.md
//! §3.2): what the catalogue's `Message` sightings are made from.
//!
//! The one form recognized is the protocol-07 §2.1 room URI,
//! `mimi://<host>/r/<room-id>`, since no draft defines a join link
//! (decision mimid-1wgh.304). It is found in the text the store keeps as
//! a message's body and in every inline `text/uri-list` part (RFC 2483),
//! never in an `ExternalPart` URL (decision mimid-1wgh.305). Pure: nothing
//! is fetched, looked up or written.
//!
//! A candidate starts at `mimi://`, in any case, that is not the tail of a
//! longer scheme (`xmimi://` is not one). It ends at the first character
//! that ends a URI written in prose: Unicode whitespace, one of
//! `<>()[]{}"'` or a backtick, a control character (NUL, DEL and C1
//! among them), a format control (general category Cf, which covers the
//! bidi and zero-width characters; RFC 3987 §4.1: an IRI never contains
//! the bidi ones). It then loses any trailing `.,;:!?` and non-ASCII
//! punctuation (general category P*: closing curly quotes and
//! guillemets, CJK full stops), in any mix, so prose in any script,
//! Markdown links (`[x](...)`) and autolinks (`<...>`) all work; an
//! opening quote is before `mimi://`, outside the candidate. Punctuation
//! inside the candidate stays in it.
//!
//! A candidate with other non-ASCII characters in it is an IRI, and is
//! mapped to its URI as RFC 3987 §3.1 says: put in NFC, then each
//! non-ASCII letter, digit, mark or punctuation mark (general categories
//! L*, N*, M*, P*: all RFC 3987 §2.2 `ucschar`s) replaced by its UTF-8
//! octets, percent-encoded in uppercase hex. So
//! `mimi://a.example/r/clubé` is `mimi://a.example/r/club%C3%A9`, and
//! so is the same text with `e` and U+0301 COMBINING ACUTE ACCENT, which
//! RFC 3987 §5.3.2.2 calls canonically equivalent, and
//! `mimi://a.example/r/club·house` is `mimi://a.example/r/club%C2%B7house`,
//! not `club`. A non-ASCII symbol or
//! private-use or unassigned character in it makes it no room URI; it is
//! never cut to a prefix, which would name another room (decision
//! mimid-1wgh.329). What is left is a room URI only if:
//!
//! - it is at most [`MAX_ROOM_URI_LEN`] octets both as written and as a
//!   URI, query and fragment included (decision mimid-1wgh.306);
//! - it is an RFC 3986 `URI` ([`mimi_protocol::IdentifierUri::new`]);
//! - its authority is a host alone: no userinfo, no port, and only ASCII
//!   letters, digits, `-` and `.` (a DNS name; an IDN in A-label form;
//!   a host with a non-ASCII character in it is not one);
//! - its path is `/r/` and one non-empty segment.
//!
//! The room is the URI without its query and fragment, in the normal form
//! the store compares room URIs in
//! ([`mimid_agent_core::uri::normalized_uri`]: scheme and host in
//! lowercase, percent-encodings' hex in uppercase, encoded unreserved
//! characters decoded; the room ID otherwise as written, since it is
//! case-sensitive; decision mimid-1wgh.329). At most
//! [`MAX_ROOM_URIS_PER_MESSAGE`] distinct rooms are taken from one
//! message, in order of appearance (decision mimid-1wgh.307), and the
//! message's own room is not one of them.
//!
//! # Limitations
//!
//! - Only the protocol-07 §2.1 room URI is recognized: not `im:` URIs,
//!   which no draft gives a room form, and not an `https` page about a
//!   room (room-catalogue.md §11 items 9 and 10).
//! - A URI broken by a character that ends it (a line break, a bidi or
//!   zero-width character) is cut there, and what is left before it is
//!   taken if it is a room URI by itself:
//!   `mimi://a.example/r/club\u{202E}x` names `club`.
//! - A room ID that really ends in punctuation (`.`, `!`, `”`, `。`) is
//!   found without it. Text run on after a CJK full stop with no space,
//!   as Chinese and Japanese are written, stays in the candidate:
//!   `mimi://a.example/r/club。次` is the room `club%E3%80%82%E6%AC%A1`.
//! - The candidate is put in NFC although RFC 3987 §3.1 step 1c says not
//!   to normalize an IRI that arrives in UTF-8: a room URI in a chat
//!   message is text a person typed, the step 1a case (decision
//!   mimid-1wgh.329). A room whose ID was made in another form is not
//!   found by its spelling in that form.
//! - A non-ASCII host is not converted to an A-label (the RFC 3987 §3.1
//!   MAY): it is no room.
//! - A URI run straight into an emoji or another non-ASCII symbol is
//!   dropped, not cut.
//! - Two room URIs joined without a separator (`...r/a,mimi://...`) are
//!   one candidate, and it is no room URI.
//! - A `text/uri-list` part is scanned as text, comment lines included;
//!   one that is not UTF-8 is not scanned at all (decision
//!   mimid-1wgh.329).
//! - The body is scanned before the `text/uri-list` parts, whatever
//!   their order in the message.

use mimi_content::{NestedPart, Part};
use mimid_agent_core::uri::normalized_uri;
use std::borrow::Cow;
use std::fmt::Write as _;
use unicode_normalization::UnicodeNormalization;
use unicode_properties::{GeneralCategory, GeneralCategoryGroup, UnicodeGeneralCategory};

/// The longest room URI taken from a message, in octets as written,
/// query and fragment included; a longer one is not a sighting.
/// INVENTED, NOT FROM SPEC: decision mimid-1wgh.306.
pub const MAX_ROOM_URI_LEN: usize = 512;

/// The most distinct room URIs taken from one message, in order of
/// appearance; the rest are left out. As
/// [`crate::content::MAX_CALLS_PER_MESSAGE`] bounds calls. INVENTED, NOT
/// FROM SPEC: decision mimid-1wgh.307.
pub const MAX_ROOM_URIS_PER_MESSAGE: usize = 4;

/// The scheme and the `//` that starts the authority, compared without
/// case (RFC 3986 §3.1).
const START: &[u8] = b"mimi://";

/// The rooms that the room URIs in `text` name, normalized, distinct, in
/// order of appearance, at most [`MAX_ROOM_URIS_PER_MESSAGE`], leaving
/// out `own_room` (the room the message was sent in: a message naming its
/// own room is a citation, not a meeting).
#[must_use]
pub fn room_uris(text: &str, own_room: &str) -> Vec<String> {
    let own = normalized_uri(own_room);
    let mut found = Vec::new();
    scan(text, &own, &mut found);
    found
}

/// [`room_uris`] of a received message: its stored body `body` (the
/// `text/plain` or `text/markdown` text the store keeps as
/// [`crate::record::Message::body`]), then the text of each inline
/// `text/uri-list` part under `part` (the message's `nestedPart`), in
/// order, with [`MAX_ROOM_URIS_PER_MESSAGE`] counted across them all. An
/// `ExternalPart` is never read, and a `text/uri-list` part that is not
/// UTF-8 is left out.
#[must_use]
pub fn room_uris_of_message(body: &str, part: &NestedPart, own_room: &str) -> Vec<String> {
    let own = normalized_uri(own_room);
    let mut found = Vec::new();
    scan(body, &own, &mut found);
    // An explicit stack rather than recursion: the decoder bounds the
    // nesting (mimi_content::MAX_NESTING_DEPTH), and this does not rely
    // on it.
    let mut stack = vec![part];
    while let Some(part) = stack.pop() {
        if found.len() >= MAX_ROOM_URIS_PER_MESSAGE {
            break;
        }
        match &part.part {
            Part::Single {
                content_type,
                content,
            } if is_uri_list(content_type) => {
                if let Ok(text) = std::str::from_utf8(content) {
                    scan(text, &own, &mut found);
                }
            }
            Part::Multi { parts, .. } => stack.extend(parts.iter().rev()),
            _ => {}
        }
    }
    found
}

/// The room `uri` names, normalized, if the whole of `uri` is a room URI
/// by the rules of the module documentation, with no query or fragment;
/// `None` otherwise. The form the catalogue keeps a room under, whatever
/// its source.
#[must_use]
pub fn room_uri(uri: &str) -> Option<String> {
    let bytes = uri.as_bytes();
    let starts = bytes
        .get(..START.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(START));
    if !starts || candidate_end(uri, 0) != uri.len() || uri.contains(['?', '#']) {
        return None;
    }
    room_of(uri)
}

/// Whether media type `content_type` is `text/uri-list`, with any
/// parameters, in any case (RFC 2045 §5.1).
fn is_uri_list(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case("text/uri-list")
}

/// Adds to `found` the rooms of the room URIs in `text` that are not
/// `own` or in `found` already, until it holds
/// [`MAX_ROOM_URIS_PER_MESSAGE`]. Each octet of `text` is looked at a
/// bounded number of times: a candidate is skipped whole once read.
fn scan(text: &str, own: &str, found: &mut Vec<String>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while found.len() < MAX_ROOM_URIS_PER_MESSAGE && i + START.len() <= bytes.len() {
        if !bytes[i..i + START.len()].eq_ignore_ascii_case(START) {
            i += 1;
            continue;
        }
        // `i` starts an ASCII match, so it is a character boundary.
        let end = candidate_end(text, i);
        // `xmimi://` is another scheme's URI, not this one's.
        let lookalike = i > 0 && is_scheme_char(bytes[i - 1]);
        if !lookalike
            && let Some(room) = room_of(trim_trailing(&text[i..end]))
            && room != own
            && !found.contains(&room)
        {
            found.push(room);
        }
        i = end;
    }
}

/// Whether `b` may be in a URI scheme (RFC 3986 §3.1: ALPHA, DIGIT, `+`,
/// `-`, `.`).
fn is_scheme_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

/// Where the candidate that starts at index `start` of `text` ends: the
/// index of the first character that [`ends_cleanly`], or the length of
/// `text`. `start` is a character boundary.
fn candidate_end(text: &str, start: usize) -> usize {
    text[start..]
        .char_indices()
        .find(|&(_, c)| ends_cleanly(c))
        .map_or(text.len(), |(n, _)| start + n)
}

/// Whether `c` ends a candidate cleanly: Unicode whitespace, a control
/// character (ASCII's, NUL and DEL among them, and C1), a format control
/// (general category Cf: the bidi and zero-width characters, which RFC
/// 3987 §4.1 says an IRI never contains), or one of `<>()[]{}"'` and
/// backtick (decision mimid-1wgh.329). Every other character stays in
/// the candidate: [`trim_trailing`] strips sentence punctuation from its
/// end, [`iri_to_uri`] maps the non-ASCII ones it can, and an ASCII one a
/// URI cannot hold (`|`, `^`, `\`) fails
/// [`mimi_protocol::IdentifierUri::new`].
fn ends_cleanly(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || matches!(
            c,
            '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | '`'
        )
        || (!c.is_ascii() && c.general_category() == GeneralCategory::Format)
}

/// The URI that IRI `candidate` maps to by RFC 3987 §3.1: the candidate
/// in NFC (step 1a, decision mimid-1wgh.329), then each non-ASCII letter,
/// digit, mark or punctuation mark (general categories L*, N*, M*, P*;
/// all in §2.2's `ucschar`) replaced by its UTF-8 octets as `%HH` in
/// uppercase hex (step 2). `None` if a non-ASCII
/// character of any other category is left: a symbol, a private-use or
/// unassigned code point (decision mimid-1wgh.329). A `candidate` that is
/// ASCII is returned as it is, which is step 2's identity on a URI.
fn iri_to_uri(candidate: &str) -> Option<Cow<'_, str>> {
    if candidate.is_ascii() {
        return Some(Cow::Borrowed(candidate));
    }
    let mut uri = String::with_capacity(candidate.len() * 3);
    for c in candidate.nfc() {
        if c.is_ascii() {
            uri.push(c);
            continue;
        }
        if !matches!(
            c.general_category_group(),
            GeneralCategoryGroup::Letter
                | GeneralCategoryGroup::Mark
                | GeneralCategoryGroup::Number
                | GeneralCategoryGroup::Punctuation
        ) {
            return None;
        }
        let mut utf8 = [0; 4];
        for b in c.encode_utf8(&mut utf8).bytes() {
            // Writing to a String cannot fail.
            let _ = write!(uri, "%{b:02X}");
        }
    }
    Some(Cow::Owned(uri))
}

/// `candidate` without its trailing `.,;:!?` and punctuation outside
/// ASCII (general category P*: closing quotes and guillemets, CJK full
/// stops), in any mix, which end a sentence or a quotation rather than
/// the URI (decision mimid-1wgh.329). Punctuation inside it stays.
fn trim_trailing(candidate: &str) -> &str {
    candidate.trim_end_matches(|c: char| {
        matches!(c, '.' | ',' | ';' | ':' | '!' | '?')
            || (!c.is_ascii() && c.general_category_group() == GeneralCategoryGroup::Punctuation)
    })
}

/// The room that `candidate` names, if it is a room URI as the module
/// documentation says, mapped from an IRI if it is one: without query
/// and fragment, normalized.
fn room_of(candidate: &str) -> Option<String> {
    // Checked as written first, so a long candidate is not normalized.
    if candidate.len() > MAX_ROOM_URI_LEN {
        return None;
    }
    let candidate = iri_to_uri(candidate)?;
    let candidate = candidate.as_ref();
    if candidate.len() > MAX_ROOM_URI_LEN {
        return None;
    }
    mimi_protocol::IdentifierUri::new(candidate).ok()?;
    let rest = candidate.get(START.len()..)?;
    let rest = &rest[..rest.find(['?', '#']).unwrap_or(rest.len())];
    let (host, path) = rest.split_once('/')?;
    let id = path.strip_prefix("r/")?;
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'));
    if !host_ok || id.is_empty() || id.contains('/') {
        return None;
    }
    let room = format!("mimi://{}/r/{id}", host.to_ascii_lowercase());
    Some(normalized_uri(&room).into_owned())
}

#[cfg(test)]
mod tests {
    //! Oracles: the room URIs of protocol-07 §3.1
    //! (`mimi://a.example/r/clubhouse`), of protocol-07 Appendix's
    //! franking example (`mimi://hub.example/r/Rl33FWLCYWOwxHrYnpWDQg`,
    //! whose ID is mixed case) and of mimi-content-10 §5.1
    //! (`mimi://example.com/r/engineering_team`); RFC 3986 §3.1 and
    //! §6.2.2 for case and percent-encoding; and the rules of
    //! docs/design/room-catalogue.md §3.2 and §8 "Recognizer".

    use super::*;
    use mimi_content::Disposition;

    /// protocol-07 §3.1.
    const CLUBHOUSE: &str = "mimi://a.example/r/clubhouse";
    /// mimi-content-10 §5.1.
    const ENGINEERING: &str = "mimi://example.com/r/engineering_team";
    /// protocol-07's franking example: a case-sensitive room ID.
    const MIXED: &str = "mimi://hub.example/r/Rl33FWLCYWOwxHrYnpWDQg";
    /// Some room the message was sent in, other than the ones above.
    const OWN: &str = "mimi://a.example/r/own";

    fn one(text: &str) -> Vec<String> {
        room_uris(text, OWN)
    }

    #[test]
    fn spec_room_uris_are_found_in_prose_and_markdown() {
        for uri in [CLUBHOUSE, ENGINEERING, MIXED] {
            for text in [
                uri.to_owned(),
                format!("join {uri} today"),
                format!("[the room]({uri})"),
                format!("<{uri}>"),
                format!("(see {uri})"),
                format!("\"{uri}\""),
                format!("'{uri}'"),
                format!("`{uri}`"),
                format!("{{{uri}}}"),
                format!("[{uri}]"),
                format!("line one\n{uri}\nline three"),
                format!("tab\t{uri}\r\n"),
            ] {
                assert_eq!(one(&text), vec![uri.to_owned()], "{text:?}");
            }
            for punct in ['.', ',', ';', ':', '!', '?', ')'] {
                let text = format!("go to {uri}{punct}");
                assert_eq!(one(&text), vec![uri.to_owned()], "{text:?}");
            }
            let text = format!("really? {uri}?!.");
            assert_eq!(one(&text), vec![uri.to_owned()], "{text:?}");
        }
    }

    #[test]
    fn other_uri_kinds_and_shapes_are_not_rooms() {
        for text in [
            // protocol-07 §2.1 Table 1: user, client, group, provider.
            "mimi://a.example/u/alice",
            "mimi://a.example/d/SvPfLlwBQi-6oddVRrkqpw/04c7",
            "mimi://a.example/g/clubhouse",
            "mimi://a.example",
            "mimi://a.example/",
            // The path is /r/, case-sensitive, and one non-empty segment.
            "mimi://a.example/R/clubhouse",
            "mimi://a.example/r/",
            "mimi://a.example/r",
            "mimi://a.example/r/club/house",
            "mimi://a.example/r//house",
            "mimi://a.example/x/r/clubhouse",
            // A host alone.
            "mimi:///r/clubhouse",
            "mimi://bob@a.example/r/clubhouse",
            "mimi://a.example:443/r/clubhouse",
            "mimi://a.example:/r/clubhouse",
            "mimi://[::1]/r/clubhouse",
            "mimi://127.0.0.1%2F/r/clubhouse",
            "mimi://a_b.example/r/clubhouse",
            // Not an RFC 3986 URI: invalid percent-encoding, a character
            // a URI may not hold.
            "mimi://a.example/r/club%zzhouse",
            "mimi://a.example/r/club%2",
            "mimi://a.example/r/club%",
            "mimi://a.example/r/club|house",
            "mimi://a.example/r/club\\house",
            "mimi://a.example/r/club^house",
            // Lookalike schemes.
            "xmimi://a.example/r/clubhouse",
            "mimi2://a.example/r/clubhouse",
            "mi-mimi://a.example/r/clubhouse",
            "mimi:/a.example/r/clubhouse",
            "mimi:a.example/r/clubhouse",
            "mimi:\\\\a.example/r/clubhouse",
            "mlmi://a.example/r/clubhouse",
            "m\u{0456}mi://a.example/r/clubhouse",
            "https://a.example/r/clubhouse",
            "im:alice@a.example",
            "mimi%3A//a.example/r/clubhouse",
        ] {
            assert_eq!(one(text), Vec::<String>::new(), "{text:?}");
        }
    }

    #[test]
    fn a_non_ascii_host_is_not_a_room() {
        // Only the room ID is mapped from an IRI; a host stays ASCII
        // (decision mimid-1wgh.329), composed or not, and is not
        // converted to an A-label (RFC 3987 §3.1 makes that a MAY).
        for text in [
            "mimi://b\u{fc}cher.example/r/x",
            "mimi://bu\u{308}cher.example/r/x",
            "mimi://\u{4F8B}\u{3048}.jp/r/x",
            "mimi://a.example\u{e9}/r/x",
        ] {
            assert_eq!(one(text), Vec::<String>::new(), "{text:?}");
        }
        // An IDN in A-label form is ASCII and is taken.
        assert_eq!(
            one("mimi://xn--bcher-kva.example/r/x"),
            vec!["mimi://xn--bcher-kva.example/r/x".to_owned()]
        );
    }

    #[test]
    fn scheme_and_host_are_lowercased_and_the_id_kept() {
        assert_eq!(
            one("MIMI://A.Example/r/Club"),
            vec!["mimi://a.example/r/Club".to_owned()]
        );
        assert_eq!(
            one("Mimi://HUB.EXAMPLE/r/Rl33FWLCYWOwxHrYnpWDQg"),
            vec![MIXED.to_owned()]
        );
        // Two IDs differing in case are two rooms.
        assert_eq!(
            one("mimi://a.example/r/club mimi://a.example/r/Club"),
            vec![
                "mimi://a.example/r/club".to_owned(),
                "mimi://a.example/r/Club".to_owned()
            ]
        );
    }

    #[test]
    fn percent_encoding_is_normalized_as_the_store_compares_uris() {
        // RFC 3986 §6.2.2.1: hex in uppercase; §6.2.2.2: unreserved
        // characters decoded. `%7E` is `~`, `%41` is `A`, `%2f` stays
        // encoded as `%2F`.
        assert_eq!(
            one("mimi://a.example/r/club%7ehouse"),
            vec!["mimi://a.example/r/club~house".to_owned()]
        );
        assert_eq!(
            one("mimi://a.example/r/%41bc"),
            vec!["mimi://a.example/r/Abc".to_owned()]
        );
        assert_eq!(
            one("mimi://a.example/r/a%2fb"),
            vec!["mimi://a.example/r/a%2Fb".to_owned()]
        );
        // So two spellings of one room count once.
        assert_eq!(
            one("mimi://a.example/r/%41bc and MIMI://A.EXAMPLE/r/Abc"),
            vec!["mimi://a.example/r/Abc".to_owned()]
        );
    }

    #[test]
    fn query_and_fragment_are_dropped() {
        for text in [
            "mimi://a.example/r/clubhouse?code=1234",
            "mimi://a.example/r/clubhouse#top",
            "mimi://a.example/r/clubhouse?a=b#c",
            "mimi://a.example/r/clubhouse?",
            "mimi://a.example/r/clubhouse#",
            "<mimi://a.example/r/clubhouse?x=y>.",
        ] {
            assert_eq!(one(text), vec![CLUBHOUSE.to_owned()], "{text:?}");
        }
        // Query and fragment must still be URI syntax.
        assert_eq!(
            one("mimi://a.example/r/clubhouse?a=%zz"),
            Vec::<String>::new()
        );
        assert_eq!(
            one("mimi://a.example/r/clubhouse#a#b"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn bidi_zero_width_nul_and_controls_end_a_uri() {
        for cut in [
            '\u{202E}', // RIGHT-TO-LEFT OVERRIDE
            '\u{2066}', // LEFT-TO-RIGHT ISOLATE
            '\u{200F}', // RIGHT-TO-LEFT MARK
            '\u{200B}', // ZERO WIDTH SPACE
            '\u{200D}', // ZERO WIDTH JOINER
            '\u{FEFF}', // ZERO WIDTH NO-BREAK SPACE
            '\u{00A0}', // NO-BREAK SPACE
            '\u{3000}', // IDEOGRAPHIC SPACE
            '\u{00AD}', // SOFT HYPHEN, a format control (Cf)
            '\0', '\u{1}', '\u{7F}', '\u{85}',
        ] {
            // What is left before the character is a room URI by itself.
            let text = format!("{CLUBHOUSE}{cut}evil");
            assert_eq!(one(&text), vec![CLUBHOUSE.to_owned()], "{text:?}");
            // What is left is not.
            let text = format!("mimi://a.example/r/{cut}clubhouse");
            assert_eq!(one(&text), Vec::<String>::new(), "{text:?}");
            let text = format!("mimi://a.exa{cut}mple/r/clubhouse");
            assert_eq!(one(&text), Vec::<String>::new(), "{text:?}");
            let text = format!("mi{cut}mi://a.example/r/clubhouse");
            assert_eq!(one(&text), Vec::<String>::new(), "{text:?}");
        }
    }

    #[test]
    fn an_iri_room_id_is_mapped_to_its_uri() {
        // RFC 3987 §3.1 step 2: each non-ASCII character as its UTF-8
        // octets, percent-encoded in uppercase hex; decision
        // mimid-1wgh.329, second review. Bug mimid-7n7n.41.14 first: never
        // the prefix `club`, which is another room.
        let club_e = "mimi://a.example/r/club%C3%A9";
        for text in [
            "mimi://a.example/r/club\u{e9}",
            "join mimi://a.example/r/club\u{e9} today",
            "<mimi://a.example/r/club\u{e9}>",
            "[x](mimi://a.example/r/club\u{e9})",
            "mimi://a.example/r/club\u{e9}.",
            "mimi://a.example/r/club\u{e9}?code=\u{e9}#\u{e9}",
            // RFC 3987 §5.3.2.2: e and U+0301 COMBINING ACUTE ACCENT is
            // canonically equivalent; NFC makes it the same room.
            "mimi://a.example/r/clube\u{301}",
            // Already the URI: §3.1's mapping is the identity on it.
            "mimi://a.example/r/club%c3%a9",
        ] {
            assert_eq!(one(text), vec![club_e.to_owned()], "{text:?}");
        }
        // Two spellings of one room count once.
        assert_eq!(
            one(
                "mimi://a.example/r/club\u{e9} mimi://a.example/r/clube\u{301} mimi://a.example/r/club%C3%A9"
            ),
            vec![club_e.to_owned()]
        );
        // Letters, digits and marks of any script; NFC, not NFKC, so
        // SUPERSCRIPT TWO stays itself.
        for (iri, uri) in [
            ("club\u{e9}house", "club%C3%A9house"),
            ("stra\u{df}e", "stra%C3%9Fe"),
            ("\u{4E2D}\u{6587}", "%E4%B8%AD%E6%96%87"),
            ("\u{0663}", "%D9%A3"),
            ("x\u{00B2}", "x%C2%B2"),
            ("\u{301}x", "%CC%81x"),
            // HANGUL CHOSEONG KIYEOK, JUNGSEONG A: NFC composes GA.
            ("\u{1100}\u{1161}", "%EA%B0%80"),
        ] {
            let text = format!("mimi://a.example/r/{iri}");
            assert_eq!(
                one(&text),
                vec![format!("mimi://a.example/r/{uri}")],
                "{text:?}"
            );
        }
        // The case of the ID is kept, as for ASCII.
        assert_eq!(
            one("mimi://a.example/r/\u{c9}"),
            vec!["mimi://a.example/r/%C3%89".to_owned()]
        );
    }

    #[test]
    fn a_non_ascii_symbol_or_private_use_character_drops_the_candidate() {
        // Decision mimid-1wgh.329: neither ends a URI nor is mapped. Never
        // the prefix `club`.
        for c in ['\u{20AC}', '\u{1F600}', '\u{2192}', '\u{E000}', '\u{FDD0}'] {
            for text in [
                format!("mimi://a.example/r/club{c}"),
                format!("mimi://a.example/r/club{c}house"),
                format!("mimi://a.example/r/club\u{e9}{c}"),
            ] {
                assert_eq!(one(&text), Vec::<String>::new(), "{text:?}");
            }
            // The scan goes on past the dropped candidate.
            let text = format!("mimi://a.example/r/club{c} {ENGINEERING}");
            assert_eq!(one(&text), vec![ENGINEERING.to_owned()], "{text:?}");
        }
    }

    #[test]
    fn trailing_unicode_punctuation_is_stripped() {
        // Decision mimid-1wgh.329, third reading: general category P*
        // outside ASCII at the end of a candidate is stripped as ASCII
        // `.,;:!?` is; an opening mark is before `mimi://`, outside it.
        for (open, close) in [
            ("\u{201C}", "\u{201D}"),  // curly double quotes
            ("\u{2018}", "\u{2019}"),  // curly single quotes
            ("\u{AB}", "\u{BB}"),      // guillemets
            ("\u{300C}", "\u{300D}"),  // CJK corner brackets
            ("", "\u{3002}"),          // IDEOGRAPHIC FULL STOP
            ("", "\u{3001}"),          // IDEOGRAPHIC COMMA
            ("", "\u{FF01}"),          // FULLWIDTH EXCLAMATION MARK
            ("", "\u{2026}"),          // HORIZONTAL ELLIPSIS
            ("\u{BF}", "?"),           // inverted question mark
            ("\u{201C}", "\u{201D}."), // closing quote, then full stop
            ("\u{201C}", ".\u{201D}"), // full stop, then closing quote
            ("\u{AB}", "\u{BB}\u{3002}"),
        ] {
            for after in ["", " and on", "\n"] {
                let text = format!("{open}{CLUBHOUSE}{close}{after}");
                assert_eq!(one(&text), vec![CLUBHOUSE.to_owned()], "{text:?}");
                let text = format!("{open}mimi://a.example/r/club\u{e9}{close}{after}");
                assert_eq!(
                    one(&text),
                    vec!["mimi://a.example/r/club%C3%A9".to_owned()],
                    "{text:?}"
                );
            }
        }
    }

    #[test]
    fn interior_unicode_punctuation_is_encoded_not_cut() {
        // RFC 3987 §2.2 `ucschar` holds punctuation too; §3.1 step 2 maps
        // it. Never the prefix `club`, which is another room.
        for (iri, uri) in [
            ("club\u{B7}house", "club%C2%B7house"), // MIDDLE DOT
            ("a\u{2010}b", "a%E2%80%90b"),          // HYPHEN
            ("a\u{2014}b", "a%E2%80%94b"),          // EM DASH
            ("a\u{3002}b", "a%E3%80%82b"),          // IDEOGRAPHIC FULL STOP
            ("a\u{201D}.b", "a%E2%80%9D.b"),
        ] {
            for text in [
                format!("mimi://a.example/r/{iri}"),
                format!("\u{201C}mimi://a.example/r/{iri}\u{201D}."),
            ] {
                assert_eq!(
                    one(&text),
                    vec![format!("mimi://a.example/r/{uri}")],
                    "{text:?}"
                );
            }
        }
    }

    #[test]
    fn a_uri_ending_cleanly_before_a_non_ascii_character_is_kept() {
        let club = "mimi://a.example/r/club";
        // Whitespace, delimiters, bidi and zero-width characters and other
        // controls end it, even with a non-ASCII letter right after.
        for end in [
            " ",
            "\u{3000}",
            "<",
            ">",
            "(",
            ")",
            "[",
            "]",
            "{",
            "}",
            "\"",
            "'",
            "`",
            "\u{202E}",
            "\u{2067}",
            "\u{200E}",
            "\u{200B}",
            "\u{2060}",
            "\u{FEFF}",
            "\u{00AD}",
            "\u{E0001}",
            "\0",
            "\u{85}",
        ] {
            let text = format!("{club}{end}\u{e9}t\u{e9}");
            assert_eq!(one(&text), vec![club.to_owned()], "{text:?}");
        }
        // Trailing punctuation is stripped once something ends it; run
        // straight into a letter it is inside the URI, as with ASCII.
        for punct in [".", ",", ";", ":", "!", "?", "?!."] {
            for after in ["", " \u{e9}t\u{e9}", "\n", ")", "\u{200B}\u{e9}"] {
                let text = format!("{club}{punct}{after}");
                assert_eq!(one(&text), vec![club.to_owned()], "{text:?}");
            }
        }
        assert_eq!(
            one(&format!("{club}.\u{e9}t\u{e9}")),
            vec![format!("{club}.%C3%A9t%C3%A9")]
        );
        assert_eq!(one(&format!("{club}.et")), vec![format!("{club}.et")]);
        // An ending character is never mapped (RFC 3987 §4.1: an IRI does
        // not contain bidi formatting characters), even after a mapped
        // letter.
        for end in ["\u{200F}", "\u{202E}", "\u{200B}", "\u{2066}"] {
            let text = format!("{club}\u{e9}{end}x");
            assert_eq!(one(&text), vec![format!("{club}%C3%A9")], "{text:?}");
        }
    }

    #[test]
    fn percent_encoded_non_ascii_is_a_room() {
        // RFC 3986 §2.1: what a URI holds of a non-ASCII character is its
        // UTF-8 octets, percent-encoded; §6.2.2.1: the hex in uppercase.
        assert_eq!(
            one("mimi://a.example/r/club%c3%a9 here"),
            vec!["mimi://a.example/r/club%C3%A9".to_owned()]
        );
        assert_eq!(
            one("mimi://a.example/r/club%C3%A9."),
            vec!["mimi://a.example/r/club%C3%A9".to_owned()]
        );
    }

    #[test]
    fn an_ascii_character_a_uri_cannot_hold_taints_the_candidate() {
        // `|`, `^` and `\` are not in RFC 3986's grammar and not in the
        // end set: the candidate runs through them and is not a URI.
        for c in ['|', '^', '\\'] {
            for text in [
                format!("mimi://a.example/r/club{c}"),
                format!("mimi://a.example/r/club{c} today"),
            ] {
                assert_eq!(one(&text), Vec::<String>::new(), "{text:?}");
            }
        }
    }

    #[test]
    fn a_uri_split_across_lines_is_not_joined() {
        assert_eq!(one("mimi://a.example/r/\nclubhouse"), Vec::<String>::new());
        assert_eq!(one("mimi://a.example/\nr/clubhouse"), Vec::<String>::new());
        assert_eq!(one("mimi://\na.example/r/clubhouse"), Vec::<String>::new());
        assert_eq!(
            one("mimi://a.example/r/club\r\nhouse"),
            vec!["mimi://a.example/r/club".to_owned()]
        );
    }

    #[test]
    fn max_room_uri_len_at_and_past() {
        let prefix = "mimi://a.example/r/";
        let at = format!("{prefix}{}", "x".repeat(MAX_ROOM_URI_LEN - prefix.len()));
        assert_eq!(at.len(), MAX_ROOM_URI_LEN);
        assert_eq!(one(&format!("see {at}.")), vec![at.clone()]);
        let past = format!("{at}x");
        assert_eq!(one(&format!("see {past}.")), Vec::<String>::new());
        // The query counts: the URI as written is past the limit.
        let with_query = format!("{prefix}x?{}", "q".repeat(MAX_ROOM_URI_LEN));
        assert_eq!(one(&with_query), Vec::<String>::new());
        let with_query = format!(
            "{prefix}x?{}",
            "q".repeat(MAX_ROOM_URI_LEN - prefix.len() - 2)
        );
        assert_eq!(with_query.len(), MAX_ROOM_URI_LEN);
        assert_eq!(one(&with_query), vec![format!("{prefix}x")]);
    }

    #[test]
    fn max_room_uris_per_message_at_and_past() {
        let rooms: Vec<String> = (0..=MAX_ROOM_URIS_PER_MESSAGE)
            .map(|n| format!("mimi://a.example/r/room{n}"))
            .collect();
        let at = rooms[..MAX_ROOM_URIS_PER_MESSAGE].join(" ");
        assert_eq!(one(&at), rooms[..MAX_ROOM_URIS_PER_MESSAGE].to_vec());
        let past = rooms.join(" ");
        assert_eq!(one(&past), rooms[..MAX_ROOM_URIS_PER_MESSAGE].to_vec());
        // Duplicates, the own room and rejected candidates do not count.
        let text = format!(
            "{r0} {r0} MIMI://A.EXAMPLE/r/room0 {OWN} mimi://a.example/u/x {r1} {r2} {r3} {r4}",
            r0 = rooms[0],
            r1 = rooms[1],
            r2 = rooms[2],
            r3 = rooms[3],
            r4 = rooms[4],
        );
        assert_eq!(one(&text), rooms[..MAX_ROOM_URIS_PER_MESSAGE].to_vec());
    }

    #[test]
    fn room_uri_takes_a_whole_room_uri_only() {
        assert_eq!(room_uri(CLUBHOUSE), Some(CLUBHOUSE.to_owned()));
        assert_eq!(
            room_uri("MIMI://A.Example/r/%41b"),
            Some("mimi://a.example/r/Ab".to_owned())
        );
        for not in [
            "",
            "mimi:/",
            "mimi://a.example/r/x?y",
            "mimi://a.example/r/x#y",
            "mimi://a.example/r/x y",
            " mimi://a.example/r/x",
            "mimi://a.example/r/x\u{200B}",
            "mimi://a.example/r/x\0",
            "mimi://a.example/u/x",
            "see mimi://a.example/r/x",
        ] {
            assert_eq!(room_uri(not), None, "{not:?}");
        }
    }

    #[test]
    fn the_own_room_is_skipped_in_any_spelling() {
        assert_eq!(room_uris(CLUBHOUSE, CLUBHOUSE), Vec::<String>::new());
        assert_eq!(
            room_uris("MIMI://A.EXAMPLE/r/clubhouse?x#y.", CLUBHOUSE),
            Vec::<String>::new()
        );
        assert_eq!(
            room_uris(CLUBHOUSE, "MIMI://A.Example/r/clubhouse"),
            Vec::<String>::new()
        );
        assert_eq!(
            room_uris(&format!("{CLUBHOUSE} {ENGINEERING}"), CLUBHOUSE),
            vec![ENGINEERING.to_owned()]
        );
    }

    #[test]
    fn ten_mebibytes_of_schemes_finish_in_linear_time() {
        let started = std::time::Instant::now();
        let glued = "mimi://".repeat(10 * 1024 * 1024 / 7);
        assert_eq!(one(&glued), Vec::<String>::new());
        let spaced = "mimi:// ".repeat(10 * 1024 * 1024 / 8);
        assert_eq!(one(&spaced), Vec::<String>::new());
        let near = "mimi://a.example/r/ ".repeat(10 * 1024 * 1024 / 20);
        assert_eq!(one(&near), Vec::<String>::new());
        let long = format!("mimi://a.example/r/{}", "x".repeat(10 * 1024 * 1024));
        assert_eq!(one(&long), Vec::<String>::new());
        // A quadratic scan of 10 MiB would take hours; a linear one, well
        // under a second even unoptimized. The bound is loose so a loaded
        // machine does not fail it.
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
    }

    fn single(content_type: &str, content: &[u8]) -> NestedPart {
        NestedPart {
            disposition: Disposition::RENDER,
            language: String::new(),
            part: Part::Single {
                content_type: content_type.to_owned(),
                content: content.to_vec(),
            },
        }
    }

    fn multi(parts: Vec<NestedPart>) -> NestedPart {
        NestedPart {
            disposition: Disposition::RENDER,
            language: String::new(),
            part: Part::Multi {
                part_semantics: mimi_content::PartSemantics::ProcessAll,
                parts,
            },
        }
    }

    fn external(url: &str) -> NestedPart {
        NestedPart {
            disposition: Disposition::RENDER,
            language: String::new(),
            part: Part::External(mimi_content::ExternalPart {
                content_type: "text/uri-list".to_owned(),
                url: url.to_owned(),
                expires: 0,
                size: 0,
                enc_alg: 0,
                key: Vec::new(),
                nonce: Vec::new(),
                aad: Vec::new(),
                hash_alg: 0,
                content_hash: Vec::new(),
                description: String::new(),
                filename: String::new(),
            }),
        }
    }

    #[test]
    fn uri_list_parts_are_read_and_external_parts_are_not() {
        let body = format!("hello {CLUBHOUSE}");
        let part = multi(vec![
            single("text/plain", body.as_bytes()),
            // RFC 2483 §5: CRLF lines, `#` comments.
            single(
                "Text/URI-List; charset=utf-8",
                format!("# rooms\r\n{ENGINEERING}\r\n{CLUBHOUSE}\r\n").as_bytes(),
            ),
            external(MIXED),
            multi(vec![
                single("text/uri-list", b"mimi://b.example/r/deep\r\n"),
                single("text/html", b"<a href=\"mimi://b.example/r/html\">x</a>"),
            ]),
        ]);
        assert_eq!(
            room_uris_of_message(&body, &part, OWN),
            vec![
                CLUBHOUSE.to_owned(),
                ENGINEERING.to_owned(),
                "mimi://b.example/r/deep".to_owned(),
            ]
        );
    }

    #[test]
    fn a_uri_list_part_that_is_not_utf8_is_skipped() {
        let mut content = format!("{CLUBHOUSE}\r\n").into_bytes();
        content.extend_from_slice(&[0xFF, 0xFE, b'\r', b'\n']);
        content.extend_from_slice(ENGINEERING.as_bytes());
        let part = multi(vec![
            single("text/uri-list", &content),
            single("text/uri-list", format!("{MIXED}\r\n").as_bytes()),
        ]);
        assert_eq!(room_uris_of_message("", &part, OWN), vec![MIXED.to_owned()]);
    }

    #[test]
    fn the_limit_counts_across_body_and_parts() {
        let body: Vec<String> = (0..3).map(|n| format!("mimi://a.example/r/b{n}")).collect();
        let list = "mimi://a.example/r/b0\r\nmimi://a.example/r/l0\r\nmimi://a.example/r/l1\r\n";
        let part = single("text/uri-list", list.as_bytes());
        let mut want = body.clone();
        want.push("mimi://a.example/r/l0".to_owned());
        assert_eq!(room_uris_of_message(&body.join(" "), &part, OWN), want);
    }

    #[test]
    fn deep_nesting_does_not_overflow() {
        let mut part = single("text/uri-list", CLUBHOUSE.as_bytes());
        for _ in 0..100_000 {
            part = multi(vec![part]);
        }
        assert_eq!(
            room_uris_of_message("", &part, OWN),
            vec![CLUBHOUSE.to_owned()]
        );
        // Dropping a 100 000-deep part recurses in its Drop; leak it
        // rather than test the standard library's stack.
        std::mem::forget(part);
    }
}
