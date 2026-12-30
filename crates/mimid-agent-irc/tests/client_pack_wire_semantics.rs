//! What the client packs' READMEs may and may not promise about bytes.
//!
//! A pack can send a `MIMID` line whose bytes are exactly what the user
//! typed and still not give the service exactly what the user typed,
//! because the two ends of the line disagree about what a parameter is.
//! `MIMID` with separate parameters is the compatibility form; the
//! exact-free-text form is a trailing parameter, which `PRIVMSG *mimid`,
//! `SQUERY *mimid` and `MIMID :<command>` all carry.
//!
//! These fixtures hold the service surface to that, so no pack README
//! can claim otherwise and no later change to the parser can quietly
//! make the claim false (epic mimid-b26j; decision mimid-1wgh.403).

#![forbid(unsafe_code)]

use mimid_agent_irc::line;
use mimid_agent_store::service::after_words;

/// A command whose free text has two spaces between its last two words
/// and so cannot survive being split and rejoined.
const TYPED: &str = "burn #chan hello  world";

/// What `Session::command`'s `MIMID` arm hands the service: the line's
/// parameters joined with one space each.
fn service_sees(raw: &str) -> String {
    let parsed = line::parse(raw).unwrap_or_else(|| panic!("{raw} parses"));
    assert_eq!(parsed.command, "MIMID", "{raw}");
    parsed.params.join(" ")
}

/// What the `*mimid` nick's handler is given: the trailing parameter.
fn service_nick_sees(raw: &str) -> String {
    let parsed = line::parse(raw).unwrap_or_else(|| panic!("{raw} parses"));
    parsed
        .params
        .last()
        .unwrap_or_else(|| panic!("{raw} has a parameter"))
        .clone()
}

/// `MIMID <command>` as separate parameters loses runs of spaces: the
/// parser splits on them and the handler joins with one. A pack may
/// call these bytes exact on the wire; it may not call the result exact
/// free text at the service.
#[test]
fn mimid_with_separate_parameters_does_not_preserve_free_text() {
    assert_eq!(
        service_sees(&format!("MIMID {TYPED}")),
        "burn #chan hello world"
    );
    assert_ne!(service_sees(&format!("MIMID {TYPED}")), TYPED);
}

/// `MIMID :<command>` is one trailing parameter, so nothing is split
/// and nothing is rejoined.
#[test]
fn mimid_with_a_trailing_parameter_preserves_free_text() {
    assert_eq!(service_sees(&format!("MIMID :{TYPED}")), TYPED);
}

/// `PRIVMSG *mimid :<command>`, what `/msg *mimid` sends, is the
/// exact-free-text path every pack README points at.
#[test]
fn privmsg_to_the_service_nick_preserves_free_text() {
    let raw = format!("PRIVMSG *mimid :{TYPED}");
    assert_eq!(line::parse(&raw).expect("parses").command, "PRIVMSG");
    assert_eq!(service_nick_sees(&raw), TYPED);
}

/// `SQUERY *mimid :<command>`, RFC 2812 §3.5.2's own verb for a
/// service, carries the same trailing parameter.
#[test]
fn squery_to_the_service_nick_preserves_free_text() {
    let raw = format!("SQUERY *mimid :{TYPED}");
    assert_eq!(line::parse(&raw).expect("parses").command, "SQUERY");
    assert_eq!(service_nick_sees(&raw), TYPED);
}

/// Once the service has the command, its own parser keeps the spacing
/// inside a text tail: `after_words` trims only what is before it.
#[test]
fn the_service_keeps_the_spacing_inside_a_text_tail() {
    assert_eq!(after_words(TYPED, 2), "hello  world");
    assert_eq!(after_words("burn #chan   hello  world", 2), "hello  world");
    assert_eq!(after_words(TYPED, 9), "");
}

/// A tab is not a space to the parser either: it is not a parameter
/// separator, so it survives inside a trailing parameter and inside the
/// service's text tail. A pack whose client splits on all whitespace
/// cannot promise this, which is why each README states its own limits.
#[test]
fn a_tab_is_not_a_parameter_separator() {
    let typed = "burn #chan hello\tworld";
    assert_eq!(service_sees(&format!("MIMID :{typed}")), typed);
    assert_eq!(after_words(typed, 2), "hello\tworld");
}
