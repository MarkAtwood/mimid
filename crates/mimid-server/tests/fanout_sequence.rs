//! `mimi-fanout-sequence` as an RFC 9651 Integer with its parameters
//! ignored (draft-atwood-mimi-catchup "Where it travels"; decision
//! mimid-1wgh.37.104.16): the fixture cases of
//! tests/fixtures/fanout-sequence, then the limits and hostile values
//! too large to keep as fixtures.

use mimid_server::fanout_sequence::{
    MAX_BYTE_SEQUENCE_LEN, MAX_FIELD_VALUE_LEN, MAX_KEY_LEN, MAX_PARAMETERS, MAX_SEQUENCE,
    MAX_STRING_LEN, MAX_TOKEN_LEN, ParseError, Sequences, parse, parse_lines,
    parse_lines_sequences, parse_sequences,
};

const CASES: &str = include_str!("fixtures/fanout-sequence/cases.txt");

fn unhex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    assert!(text.len().is_multiple_of(2), "odd hex {text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Which kind of failure an `ignore:<kind>` case names.
fn kind(error: ParseError) -> &'static str {
    match error {
        ParseError::Syntax(_) | ParseError::TooLarge(_) => "syntax",
        ParseError::NotInteger => "not-integer",
        ParseError::OutOfRange => "out-of-range",
        _ => "unknown",
    }
}

/// Decode each fixture, compare it to the expected outcome, and, for
/// the bare form the writer emits, re-encode it as the writer does
/// (`u64::to_string`, crate::peer) and require the same bytes.
#[test]
fn every_fixture_case_reads_as_rfc_9651_says() {
    let mut cases = 0;
    let mut canonical = 0;
    for line in CASES.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(' ');
        let value = unhex(fields.next().expect("hex"));
        let expected = fields.next().expect("expected");
        let is_canonical = fields.next() == Some("canonical");
        let got = parse(&value);
        match expected.strip_prefix("ignore:") {
            Some(want) => {
                let error = got.expect_err(line);
                assert_eq!(kind(error), want, "{line}: {error}");
            }
            None => {
                let want: u64 = expected.parse().expect("number");
                assert_eq!(got, Ok(want), "{line}");
                if is_canonical {
                    assert_eq!(want.to_string().as_bytes(), value.as_slice(), "{line}");
                    canonical += 1;
                }
            }
        }
        cases += 1;
    }
    assert!(cases >= 50, "only {cases} cases read");
    assert!(canonical >= 3, "only {canonical} canonical cases read");
}

#[test]
fn every_sequence_the_writer_can_send_reads_back() {
    for sequence in [1, 2, 9, 10, 99, 4_294_967_296, MAX_SEQUENCE] {
        assert_eq!(parse(sequence.to_string().as_bytes()), Ok(sequence));
    }
    assert_eq!(
        parse((MAX_SEQUENCE + 1).to_string().as_bytes()),
        Err(ParseError::Syntax("integer longer than 15 digits"))
    );
}

#[test]
fn no_lines_is_no_header_and_two_lines_fail() {
    assert_eq!(parse_lines(std::iter::empty()), Ok(None));
    assert_eq!(parse_lines([b"7;a".as_slice()]), Ok(Some(7)));
    // RFC 9651 §4.2 joins field lines with a comma, which cannot follow
    // an Item, even when both lines carry the same value.
    assert!(parse_lines([b"7".as_slice(), b"7".as_slice()]).is_err());
    assert!(parse_lines([b"7".as_slice(), b"".as_slice()]).is_err());
}

#[test]
fn parameter_count_at_and_past_the_limit() {
    let at = format!("1{}", ";a".repeat(MAX_PARAMETERS));
    assert_eq!(parse(at.as_bytes()), Ok(1));
    let past = format!("1{}", ";a".repeat(MAX_PARAMETERS + 1));
    assert_eq!(
        parse(past.as_bytes()),
        Err(ParseError::TooLarge("parameters"))
    );
}

#[test]
fn key_length_at_and_past_the_limit() {
    let at = format!("1;{}=1", "k".repeat(MAX_KEY_LEN));
    assert_eq!(parse(at.as_bytes()), Ok(1));
    let past = format!("1;{}=1", "k".repeat(MAX_KEY_LEN + 1));
    assert_eq!(parse(past.as_bytes()), Err(ParseError::TooLarge("key")));
}

#[test]
fn string_length_at_and_past_the_limit() {
    let at = format!("1;s=\"{}\"", "x".repeat(MAX_STRING_LEN));
    assert_eq!(parse(at.as_bytes()), Ok(1));
    let past = format!("1;s=\"{}\"", "x".repeat(MAX_STRING_LEN + 1));
    assert_eq!(parse(past.as_bytes()), Err(ParseError::TooLarge("string")));
    let display = format!("1;s=%\"{}\"", "%c3%a9".repeat(MAX_STRING_LEN / 2 + 1));
    assert_eq!(
        parse(display.as_bytes()),
        Err(ParseError::TooLarge("display string"))
    );
}

#[test]
fn token_length_at_and_past_the_limit() {
    let at = format!("1;t={}", "t".repeat(MAX_TOKEN_LEN));
    assert_eq!(parse(at.as_bytes()), Ok(1));
    let past = format!("1;t={}", "t".repeat(MAX_TOKEN_LEN + 1));
    assert_eq!(parse(past.as_bytes()), Err(ParseError::TooLarge("token")));
}

#[test]
fn byte_sequence_length_at_and_past_the_limit() {
    // 16,384 zero octets are 21,844 base64 characters with "=" padding.
    let at_len = MAX_BYTE_SEQUENCE_LEN.div_ceil(3) * 4;
    let mut at = "A".repeat(at_len - 2);
    at.push_str("==");
    assert_eq!(parse(format!("1;chain=:{at}:").as_bytes()), Ok(1));
    let past = "A".repeat(at_len);
    assert_eq!(
        parse(format!("1;chain=:{past}:").as_bytes()),
        Err(ParseError::TooLarge("byte sequence"))
    );
}

#[test]
fn a_field_value_past_its_limit_is_not_read() {
    let past = format!("1{}", " ".repeat(MAX_FIELD_VALUE_LEN));
    assert_eq!(
        parse(past.as_bytes()),
        Err(ParseError::TooLarge("field value"))
    );
    let half = vec![b' '; MAX_FIELD_VALUE_LEN / 2 + 1];
    assert_eq!(
        parse_lines([half.as_slice(), half.as_slice()]),
        Err(ParseError::TooLarge("field value"))
    );
}

#[test]
fn hostile_values_fail_closed() {
    let mut hostile: Vec<Vec<u8>> = vec![
        // Deep nesting of inner lists, as an Item and as a parameter.
        format!("{}1{}", "(".repeat(10_000), ")".repeat(10_000)).into_bytes(),
        format!("1;a={}", "(".repeat(10_000)).into_bytes(),
        // Many members, as a List would carry them.
        "1, ".repeat(5_000).into_bytes(),
        // A String that never closes.
        format!("1;a=\"{}", "x".repeat(1000)).into_bytes(),
        // Invalid UTF-8 inside a Display String.
        b"1;a=%\"%c3%28\"".to_vec(),
        // An overlong UTF-8 encoding of '/'.
        b"1;a=%\"%c0%af\"".to_vec(),
        // A surrogate encoded in UTF-8.
        b"1;a=%\"%ed%a0%80\"".to_vec(),
    ];
    for byte in 0u8..=0xff {
        if byte.is_ascii_digit() || byte == b' ' {
            continue;
        }
        hostile.push(vec![b'1', byte]);
    }
    for value in hostile {
        assert!(
            parse(&value).is_err(),
            "{:?}",
            String::from_utf8_lossy(&value)
        );
    }
}

/// A batch's sequences (decision mimid-1wgh.363): the Item is the first,
/// `last` the last. Decoded from values written by hand, compared, and
/// re-encoded by the writer to the same bytes; `parse` still reads the
/// Item alone, the largest sequence included; a `last` that is not a
/// sequence at or after the Item fails.
#[test]
fn a_batch_reads_as_first_and_last_and_writes_back_the_same() {
    for (value, first, last) in [
        (&b"41;last=48"[..], 41, 48),
        (b"7", 7, 7),
        (
            b"999999999999998;last=999999999999999",
            999_999_999_999_998,
            MAX_SEQUENCE,
        ),
    ] {
        let sequences = parse_sequences(value).unwrap();
        assert_eq!(sequences, Sequences { first, last });
        assert_eq!(sequences.count(), last - first + 1);
        assert_eq!(sequences.field_value().unwrap().as_bytes(), value);
        assert_eq!(parse(value).unwrap(), first);
    }
    assert_eq!(
        parse_sequences(b"5; chain=1; last=9").unwrap(),
        Sequences { first: 5, last: 9 },
        "other parameters skipped"
    );
    assert_eq!(parse_sequences(b"5;last=5").unwrap(), Sequences::one(5));
    assert_eq!(Sequences::NONE.field_value(), None);
    assert_eq!(Sequences::NONE.count(), 0);
    for value in [
        &b"5;last=4"[..],
        b"5;last=0",
        b"5;last=-6",
        b"5;last=6.0",
        b"5;last=\"6\"",
        b"5;last",
        b"5;last=?1",
    ] {
        assert_eq!(
            parse_sequences(value),
            Err(ParseError::BadLast),
            "{}",
            String::from_utf8_lossy(value)
        );
        assert!(parse(value).is_ok(), "parse ignores last");
    }
    assert_eq!(
        parse_lines_sequences([&b"5;last=9"[..]]).unwrap(),
        Some(Sequences { first: 5, last: 9 })
    );
    assert_eq!(
        parse_lines_sequences(std::iter::empty::<&[u8]>()).unwrap(),
        None
    );
}

/// Every proper prefix of every fixture and every single-octet
/// replacement: no panic, and an accepted value's canonical encoding
/// parses back to the same value.
///
/// A Structured Field is not a canonical encoding of its value: RFC 9651
/// accepts `007`, spaces and parameters, `parse` ignores `last` (decision
/// mimid-1wgh.363), and truncating `41` to `4` is a different valid
/// sequence. So byte-identical re-encoding is required only of the
/// writer's canonical form, which is what [`Sequences::field_value`]
/// emits; requiring it of every accepted spelling would reject RFC
/// 9651 itself. A panic or a canonical encoding that reads back as a
/// different value is the failure this sweep looks for.
#[test]
fn generated_octets_do_not_panic_and_keep_the_parsed_value() {
    fn check(candidate: &[u8], what: &str) {
        let decoded = std::panic::catch_unwind(|| {
            (
                parse(candidate),
                parse_sequences(candidate),
                parse_lines([candidate]),
                parse_lines_sequences([candidate]),
            )
        })
        .unwrap_or_else(|_| panic!("{what}: parser panicked"));
        let (one, sequences, lines, lines_sequences) = decoded;
        // The one-line wrappers agree with the value parsers.
        assert_eq!(lines, one.map(Some), "{what}: parse_lines");
        assert_eq!(
            lines_sequences,
            sequences.map(Some),
            "{what}: parse_lines_sequences"
        );
        if let Ok(sequence) = one {
            let canonical = sequence.to_string();
            assert_eq!(
                parse(canonical.as_bytes()),
                Ok(sequence),
                "{what}: canonical integer reads back as another value"
            );
        }
        if let Ok(sequences) = sequences {
            let canonical = sequences
                .field_value()
                .unwrap_or_else(|| panic!("{what}: a parsed sequence has no field value"));
            assert_eq!(
                parse_sequences(canonical.as_bytes()),
                Ok(sequences),
                "{what}: canonical field value reads back as another value"
            );
            assert_eq!(
                parse(canonical.as_bytes()),
                Ok(sequences.first),
                "{what}: canonical field value reads back as another first"
            );
        }
    }

    for (name, bytes) in [
        ("one", &b"7"[..]),
        ("batch", b"41;last=48"),
        ("ignored parameter", b"5; chain=1; last=9"),
        ("string parameter", b"7;note=\"hi\";last=9"),
        ("byte sequence parameter", b"7;chain=:AQI=:;last=9"),
        ("display string parameter", b"7;d=%\"%c3%a9\";last=9"),
        ("token parameter", b"7;t=tok;last=9"),
    ] {
        for len in 0..bytes.len() {
            check(&bytes[..len], &format!("{name}: truncated to {len}"));
        }
        for at in 0..bytes.len() {
            for octet in 0..=u8::MAX {
                let mut candidate = bytes.to_vec();
                candidate[at] = octet;
                check(
                    &candidate,
                    &format!("{name}: octet {at} set to {octet:#04x}"),
                );
            }
        }
    }
}
