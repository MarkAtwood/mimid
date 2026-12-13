//! Hostile frames: each is refused with the right error (decision
//! mimid-1wgh.76), and nothing panics.

use mimid_live::cbor::{self, CborError, MAX_DEPTH, MAX_ITEMS, Value};
use mimid_live::keepalive::{KeepaliveError, MAX_KEEPALIVE_SECONDS};
use mimid_live::{ClientMessage, DecodeError, Keepalive, OpKind, ProviderMessage, VERSION};

fn text(t: &str) -> Vec<u8> {
    cbor::encode(&Value::Text(t.to_owned()))
}

/// A Subscribe {"t","v","id"} with `extra` appended as more pairs.
fn subscribe_with(pairs: usize, extra: &[u8]) -> Vec<u8> {
    let mut out = vec![0xa0 + 3 + pairs as u8];
    out.extend(text("t"));
    out.extend(text("Subscribe"));
    out.extend(text("v"));
    out.push(0x02);
    out.extend(text("id"));
    out.push(0x07);
    out.extend(extra);
    out
}

fn client_error(bytes: &[u8]) -> DecodeError {
    ClientMessage::decode(bytes).unwrap_err().error
}

/// A `ClientHello` carrying `pairs` besides the members every hello has.
/// [`cbor::encode`] sorts the keys, so the frame is well formed whatever
/// order they are given in.
fn client_hello_with(pairs: &[(&str, Value)]) -> Vec<u8> {
    let mut map = vec![
        (Value::Text("v".to_owned()), Value::Uint(1)),
        (
            Value::Text("t".to_owned()),
            Value::Text("ClientHello".to_owned()),
        ),
        (
            Value::Text("versions".to_owned()),
            Value::Array(vec![Value::Uint(VERSION)]),
        ),
        (
            Value::Text("token".to_owned()),
            Value::Text("tok".to_owned()),
        ),
    ];
    map.extend(
        pairs
            .iter()
            .map(|(key, value)| (Value::Text((*key).to_owned()), value.clone())),
    );
    cbor::encode(&Value::Map(map))
}

/// A hello stating `min` and `max`.
fn hello_keepalive(min: u64, max: u64) -> Vec<u8> {
    client_hello_with(&[
        ("minIntervalSeconds", Value::Uint(min)),
        ("maxIdleSeconds", Value::Uint(max)),
    ])
}

/// The pair a hello decoded to.
fn decoded_keepalive(bytes: &[u8]) -> Option<Keepalive> {
    match ClientMessage::decode(bytes) {
        Ok(ClientMessage::Hello(hello)) => hello.keepalive,
        other => panic!("not a ClientHello: {other:?}"),
    }
}

/// Bead mimid-mm42: `15 x minIntervalSeconds` must be under
/// `4 x maxIdleSeconds` (draft-atwood-mimi-keepalive-00 §4.1), checked at
/// parse time, at the boundary and past it. 4 and 15 is the boundary
/// itself, where the two sides are equal and the comparison is strict.
///
/// (2, 7) and (30, 91) are the pairs bead mimid-f9x4.1 found: three times
/// `minIntervalSeconds` and one second more, inside which a prober has no
/// base period it may legally pace itself by, since §4.3 jitters each
/// interval down to 0.8 of the period and lets the responder refuse an
/// interval under `minIntervalSeconds` as `tooFrequent`.
#[test]
fn a_hello_whose_keepalive_leaves_no_room_for_two_probes_is_refused() {
    for (min, max) in [
        (30, 90),
        (30, 30),
        (1, 3),
        (2, 6),
        (1, 1),
        (4, 15),
        (2, 7),
        (30, 91),
        (30, 112),
    ] {
        assert_eq!(
            client_error(&hello_keepalive(min, max)),
            DecodeError::Keepalive(KeepaliveError::NoRoom { min, max }),
            "{min} and {max}"
        );
    }
    // One second more than the refused pair is the first accepted one.
    for (min, max) in [(4, 16), (1, 4), (2, 8), (30, 113)] {
        assert_eq!(
            decoded_keepalive(&hello_keepalive(min, max)),
            Some(Keepalive::new(min, max).unwrap()),
            "{min} and {max}"
        );
    }
}

/// A responder states both values as non-zero (§4.1).
#[test]
fn a_hello_whose_keepalive_is_zero_is_refused() {
    assert_eq!(
        client_error(&hello_keepalive(0, 10)),
        DecodeError::Keepalive(KeepaliveError::Zero {
            name: "minIntervalSeconds"
        })
    );
    assert_eq!(
        client_error(&hello_keepalive(10, 0)),
        DecodeError::Keepalive(KeepaliveError::Zero {
            name: "maxIdleSeconds"
        })
    );
    assert_eq!(
        client_error(&hello_keepalive(0, 0)),
        DecodeError::Keepalive(KeepaliveError::Zero {
            name: "minIntervalSeconds"
        })
    );
}

/// [`MAX_KEEPALIVE_SECONDS`] at the limit and past it, up to the largest
/// integer the wire can carry: the arithmetic of §4.1 does not overflow.
#[test]
fn a_keepalive_past_the_limit_is_refused() {
    assert_eq!(
        decoded_keepalive(&hello_keepalive(1, MAX_KEEPALIVE_SECONDS)),
        Some(Keepalive::new(1, MAX_KEEPALIVE_SECONDS).unwrap())
    );
    for (min, max, name, seconds) in [
        (
            1,
            MAX_KEEPALIVE_SECONDS + 1,
            "maxIdleSeconds",
            MAX_KEEPALIVE_SECONDS + 1,
        ),
        (
            MAX_KEEPALIVE_SECONDS + 1,
            MAX_KEEPALIVE_SECONDS,
            "minIntervalSeconds",
            MAX_KEEPALIVE_SECONDS + 1,
        ),
        (u64::MAX, u64::MAX, "minIntervalSeconds", u64::MAX),
        (1, u64::MAX, "maxIdleSeconds", u64::MAX),
    ] {
        assert_eq!(
            client_error(&hello_keepalive(min, max)),
            DecodeError::Keepalive(KeepaliveError::TooLong { name, seconds }),
            "{min} and {max}"
        );
    }
}

/// One of the pair alone states no pacing, so it is refused rather than
/// half believed (§4.1).
#[test]
fn a_hello_stating_half_the_keepalive_is_refused() {
    assert_eq!(
        client_error(&client_hello_with(&[(
            "minIntervalSeconds",
            Value::Uint(30)
        )])),
        DecodeError::Keepalive(KeepaliveError::Half {
            present: "minIntervalSeconds",
            missing: "maxIdleSeconds",
        })
    );
    assert_eq!(
        client_error(&client_hello_with(&[("maxIdleSeconds", Value::Uint(120))])),
        DecodeError::Keepalive(KeepaliveError::Half {
            present: "maxIdleSeconds",
            missing: "minIntervalSeconds",
        })
    );
}

/// A client that states neither value: the hello decodes, with no pair
/// (bead mimid-mm42's compatibility requirement).
#[test]
fn a_hello_stating_no_keepalive_decodes() {
    assert_eq!(decoded_keepalive(&client_hello_with(&[])), None);
}

#[test]
fn a_keepalive_of_the_wrong_type_is_refused() {
    for name in ["minIntervalSeconds", "maxIdleSeconds"] {
        let bytes = client_hello_with(&[
            (name, Value::Text("30".to_owned())),
            (
                if name == "maxIdleSeconds" {
                    "minIntervalSeconds"
                } else {
                    "maxIdleSeconds"
                },
                Value::Uint(120),
            ),
        ]);
        assert_eq!(client_error(&bytes), DecodeError::WrongType(name));
    }
}

#[test]
fn a_duplicate_key_is_refused() {
    let mut dup = text("id");
    dup.push(0x08);
    assert_eq!(
        client_error(&subscribe_with(1, &dup)),
        DecodeError::Cbor(CborError::DuplicateKey)
    );
}

#[test]
fn indefinite_lengths_are_refused() {
    // An indefinite map, an indefinite text, an indefinite array as a
    // member value.
    assert_eq!(
        client_error(&[0xbf, 0xff]),
        DecodeError::Cbor(CborError::Indefinite)
    );
    let mut member = text("x");
    member.extend([0x7f, 0x61, b'a', 0xff]);
    assert_eq!(
        client_error(&subscribe_with(1, &member)),
        DecodeError::Cbor(CborError::Indefinite)
    );
    let mut member = text("x");
    member.extend([0x9f, 0xff]);
    assert_eq!(
        client_error(&subscribe_with(1, &member)),
        DecodeError::Cbor(CborError::Indefinite)
    );
}

#[test]
fn a_non_shortest_id_is_refused() {
    let mut out = vec![0xa3];
    out.extend(text("t"));
    out.extend(text("Subscribe"));
    out.extend(text("v"));
    out.push(0x02);
    out.extend(text("id"));
    out.extend([0x18, 0x07]);
    assert_eq!(
        client_error(&out),
        DecodeError::Cbor(CborError::NotShortest)
    );
}

#[test]
fn trailing_bytes_are_refused() {
    let mut out = subscribe_with(0, &[]);
    out.push(0x00);
    assert_eq!(
        client_error(&out),
        DecodeError::Cbor(CborError::TrailingBytes(1))
    );
}

#[test]
fn truncated_frames_are_refused_at_every_length() {
    let whole = subscribe_with(0, &[]);
    for n in 0..whole.len() {
        assert_eq!(
            client_error(&whole[..n]),
            DecodeError::Cbor(CborError::Truncated),
            "{n}"
        );
    }
}

#[test]
fn a_huge_count_allocates_nothing() {
    // A map claiming 2^64-1 pairs, and bytes claiming 4 GiB.
    let mut out = vec![0xbb];
    out.extend([0xff; 8]);
    assert_eq!(client_error(&out), DecodeError::Cbor(CborError::Truncated));
    assert_eq!(
        client_error(&[0x5a, 0xff, 0xff, 0xff, 0xff, 0x00]),
        DecodeError::Cbor(CborError::Truncated)
    );
}

#[test]
fn nesting_past_the_limit_is_refused() {
    let at = |depth: usize| {
        let mut member = text("x");
        member.extend(std::iter::repeat_n(0x81, depth));
        member.push(0x00);
        subscribe_with(1, &member)
    };
    // The frame map is depth 0, so MAX_DEPTH - 1 arrays inside fit.
    assert!(ClientMessage::decode(&at(MAX_DEPTH - 1)).is_ok());
    assert_eq!(
        client_error(&at(MAX_DEPTH)),
        DecodeError::Cbor(CborError::TooDeep)
    );
    assert_eq!(
        client_error(&at(10_000)),
        DecodeError::Cbor(CborError::TooDeep)
    );
}

/// A Subscribe whose member `x` holds `inner`, which begins with an
/// array head of `count` items; the frame has 9 items besides `inner`'s.
fn subscribe_holding(count: usize, inner: &[u8]) -> Vec<u8> {
    let mut member = text("x");
    if count < 24 {
        member.push(0x80 | u8::try_from(count).unwrap());
    } else {
        member.push(0x9a);
        member.extend(u32::try_from(count).unwrap().to_be_bytes());
    }
    member.extend(inner);
    subscribe_with(1, &member)
}

/// Bead mimid-hehk.277: a frame of more than `MAX_ITEMS` items is
/// refused however few octets they take, counted as they are read: the
/// item past the limit is refused before it is looked at.
#[test]
fn items_past_the_limit_are_refused() {
    // The map, its three pairs, the key "x" and the array: 9 items.
    let frame_items = 9;
    let elements = MAX_ITEMS - frame_items;
    let at = subscribe_holding(elements, &vec![0x00; elements]);
    assert!(ClientMessage::decode(&at).is_ok());

    // One element more, and that one an indefinite-length break the
    // decoder would refuse as such had it read it.
    let mut zeros = vec![0x00; elements];
    zeros.push(0xff);
    assert_eq!(
        client_error(&subscribe_holding(elements + 1, &zeros)),
        DecodeError::Cbor(CborError::TooManyItems)
    );

    // Map keys and values count one each: the array holding one map of
    // n pairs makes the frame 10 + 2n items.
    let map_of = |pairs: usize| {
        let mut inner = vec![0xba];
        inner.extend(u32::try_from(pairs).unwrap().to_be_bytes());
        for i in 0..pairs {
            inner.extend(text(&format!("{i}")));
            inner.push(0x00);
        }
        subscribe_holding(1, &inner)
    };
    let pairs = (MAX_ITEMS - frame_items - 1) / 2;
    assert_eq!(frame_items + 1 + 2 * pairs, MAX_ITEMS);
    assert!(ClientMessage::decode(&map_of(pairs)).is_ok());
    assert_eq!(
        client_error(&map_of(pairs + 1)),
        DecodeError::Cbor(CborError::TooManyItems)
    );
}

#[test]
fn invalid_utf8_is_refused() {
    let mut member = text("x");
    member.extend([0x62, 0xc3, 0x28]);
    assert_eq!(
        client_error(&subscribe_with(1, &member)),
        DecodeError::Cbor(CborError::InvalidUtf8)
    );
}

#[test]
fn null_bytes_bidi_and_zero_width_text_are_data() {
    // The codec carries them; meaning is the caller's (the server checks
    // room IDs and URIs as on JMAP).
    for odd in ["a\0b", "\u{202e}moc.elpmaxe", "a\u{200b}b"] {
        let mut member = text("since");
        member.extend(text(odd));
        let decoded = ClientMessage::decode(&subscribe_with(1, &member)).unwrap();
        let ClientMessage::Request(request) = decoded else {
            panic!("not a request")
        };
        assert_eq!(
            request.op,
            mimid_live::Op::Subscribe {
                since: Some(odd.to_owned()),
                after: None,
                from_now: None,
            }
        );
    }
}

#[test]
fn floats_tags_and_undefined_are_refused() {
    for item in [
        &[0xf9, 0x3c, 0x00][..],               // 1.0, half
        &[0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0], // 1.0, double
        &[0xc1, 0x00],                         // tag 1
        &[0xf7],                               // undefined
        &[0xf0],                               // simple 16
        &[0xf8, 0x20],                         // simple 32
    ] {
        let mut member = text("x");
        member.extend(item);
        assert!(
            matches!(
                client_error(&subscribe_with(1, &member)),
                DecodeError::Cbor(CborError::Unsupported { .. })
            ),
            "{item:02x?}"
        );
    }
    // A reserved additional information value.
    assert_eq!(
        client_error(&[0x1c]),
        DecodeError::Cbor(CborError::Reserved)
    );
}

#[test]
fn unknown_type_and_version_are_named() {
    let mut out = vec![0xa3];
    out.extend(text("t"));
    out.extend(text("Teleport"));
    out.extend(text("v"));
    out.push(0x02);
    out.extend(text("id"));
    out.push(0x05);
    let error = ClientMessage::decode(&out).unwrap_err();
    assert_eq!(error.id, Some(5), "the id is reported for the Error answer");
    assert_eq!(error.error, DecodeError::UnknownType("Teleport".to_owned()));

    // Version 1, which this crate no longer speaks (bead mimid-mm42),
    // and a version after it.
    for (byte, version) in [(0x01, 1), (0x03, 3)] {
        let mut out = vec![0xa3];
        out.extend(text("t"));
        out.extend(text("Subscribe"));
        out.extend(text("v"));
        out.push(byte);
        out.extend(text("id"));
        out.push(0x07);
        assert_eq!(client_error(&out), DecodeError::UnknownVersion(version));
    }
}

/// Bead mimid-1wgh.177.1.25 (clean-room finding S14), §5.1: a frame
/// that breaks §3.3 reports no `id`, wherever its `id` is; one that
/// passes §3.3 but is not a well-formed request reports its uint `id`,
/// whichever member is at fault, except a `v` this crate does not speak
/// (§3.4).
#[test]
fn the_id_is_reported_exactly_for_frames_that_pass_section_3_3() {
    let frame = |pairs: &[(&str, &[u8])]| {
        let mut out = vec![0xa0 + pairs.len() as u8];
        for (key, value) in pairs {
            out.extend(text(key));
            out.extend(*value);
        }
        out
    };
    let subscribe = text("Subscribe");
    let id = [0x05];
    let v = [0x02];
    let reported = |bytes: &[u8]| ClientMessage::decode(bytes).unwrap_err().id;

    // §3.3 faults with `id` before them in the map, as read: a float16,
    // a tag, a non-shortest integer, a non-text key's map, invalid UTF-8.
    for fault in [
        &[0xf9, 0x00, 0x00][..],
        &[0xc0, 0x00],
        &[0x18, 0x01],
        &[0xa1, 0x01, 0x00],
        &[0x62, 0xc3, 0x28],
    ] {
        let bytes = frame(&[("id", &id), ("t", &subscribe), ("v", &v), ("x", fault)]);
        assert_eq!(reported(&bytes), None, "{fault:02x?}");
    }
    // A duplicate key after `id`.
    let bytes = frame(&[("id", &id), ("t", &subscribe), ("v", &v), ("id", &id)]);
    assert_eq!(reported(&bytes), None, "a duplicate key");

    // Good CBOR that is not a well-formed request: the id is reported.
    let since_as_uint = [0x01];
    for (what, bytes) in [
        (
            "since of the wrong type",
            frame(&[
                ("id", &id),
                ("t", &subscribe),
                ("v", &v),
                ("since", &since_as_uint),
            ]),
        ),
        ("no t", frame(&[("id", &id), ("v", &v)])),
        (
            "t not text",
            frame(&[("id", &id), ("t", &[0x01]), ("v", &v)]),
        ),
        ("no v", frame(&[("id", &id), ("t", &subscribe)])),
        (
            "v not a uint",
            frame(&[("id", &id), ("t", &subscribe), ("v", &[0x61, b'2'])]),
        ),
    ] {
        assert_eq!(reported(&bytes), Some(5), "{what}");
    }
    // No uint id: none to report.
    let bytes = frame(&[("id", &[0x61, b'5']), ("t", &subscribe), ("v", &v)]);
    assert_eq!(reported(&bytes), None, "an id that is text");
    // A version this crate does not speak: §3.4, at the connection level.
    let bytes = frame(&[("id", &id), ("t", &subscribe), ("v", &[0x03])]);
    assert_eq!(reported(&bytes), None, "v 3");
}

#[test]
fn a_frame_that_is_not_a_map_is_refused() {
    assert_eq!(client_error(&[0x80]), DecodeError::NotAMap);
    assert_eq!(client_error(&[]), DecodeError::Cbor(CborError::Truncated));
}

#[test]
fn wrong_member_types_are_named() {
    let mut member = text("since");
    member.push(0x01);
    assert_eq!(
        client_error(&subscribe_with(1, &member)),
        DecodeError::WrongType("since")
    );
}

#[test]
fn an_ack_of_no_outstanding_request_is_refused() {
    let mut out = vec![0xa4];
    out.extend(text("t"));
    out.extend(text("Ack"));
    out.extend(text("v"));
    out.push(0x02);
    out.extend(text("id"));
    out.push(0x05);
    out.extend(text("state"));
    out.extend(text("1.0"));
    let error = ProviderMessage::decode(&out, |_| None).unwrap_err();
    assert_eq!(error.error, DecodeError::UnknownRequest(5));
    assert!(ProviderMessage::decode(&out, |_| Some(OpKind::Subscribe)).is_ok());
}

/// Every one-byte change of a valid frame either decodes or is an error;
/// none panics.
#[test]
fn single_byte_corruptions_do_not_panic() {
    let whole = subscribe_with(0, &[]);
    for at in 0..whole.len() {
        for byte in 0..=255u8 {
            let mut bytes = whole.clone();
            bytes[at] = byte;
            let _ = ClientMessage::decode(&bytes);
            let _ = ProviderMessage::decode(&bytes, |_| Some(OpKind::Send));
        }
    }
}

/// Bead mimid-1wgh.177.1.25 (clean-room finding S2): §3.3 refuses a map
/// key that is not text in any map of the frame, an unknown member's
/// value included, as it refuses a float there, and from either end.
#[test]
fn a_map_key_that_is_not_text_is_refused_at_any_depth() {
    let keys: [&[u8]; 7] = [
        &[0x01],       // 1
        &[0x20],       // -1
        &[0x41, b'x'], // h'78'
        &[0xf5],       // true
        &[0xf6],       // null
        &[0x80],       // []
        &[0xa0],       // {}
    ];
    for key in keys {
        let mut top = key.to_vec();
        top.push(0x00);
        assert_eq!(
            client_error(&subscribe_with(1, &top)),
            DecodeError::Cbor(CborError::NonTextKey),
            "{key:02x?} at the top"
        );
        let mut nested = text("x");
        nested.push(0xa1);
        nested.extend(key);
        nested.push(0x00);
        assert_eq!(
            client_error(&subscribe_with(1, &nested)),
            DecodeError::Cbor(CborError::NonTextKey),
            "{key:02x?} inside an unknown member"
        );
    }
    // A Position, from the provider, with the integer key 1.
    let mut position = vec![0xa4, 0x01, 0x00];
    position.extend(text("t"));
    position.extend(text("Position"));
    position.extend(text("v"));
    position.push(0x02);
    position.extend(text("state"));
    position.extend(text("12.3"));
    assert_eq!(
        ProviderMessage::decode(&position, |_| None)
            .unwrap_err()
            .error,
        DecodeError::Cbor(CborError::NonTextKey)
    );
}

/// A map of `n` distinct 4-octet text keys, each with a null value, then
/// `tail` (more pairs, counted in `extra_pairs`).
fn wide_map(n: u32, extra_pairs: u32, tail: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut out = vec![0xba];
    out.extend((n + extra_pairs).to_be_bytes());
    for i in 0..n {
        let mut key = [0x64, 0, 0, 0, 0, 0xf6];
        let mut rest = i as usize;
        for at in (1..=4).rev() {
            key[at] = DIGITS[rest % DIGITS.len()];
            rest /= DIGITS.len();
        }
        out.extend(key);
    }
    out.extend(tail);
    out
}

/// A map of as many distinct keys as `MAX_ITEMS` allows (half a
/// million) decodes, and one more key equal to the first is refused,
/// each in time linear in the map (bead mimid-hehk.10): the decode runs
/// before a hello's token is checked, so a check that compares each key
/// with every one before it lets one unauthenticated frame hold a thread
/// for hours.
///
/// Oracle: RFC 8949 §5.6 and decision mimid-1wgh.76 (a duplicate key is
/// refused); the size is the most items a frame may hold (bead
/// mimid-hehk.277). A quadratic check makes 1.4 * 10^11 comparisons
/// here, which nextest's ten-minute limit ends.
#[test]
fn a_map_of_half_a_million_keys_is_read_in_linear_time() {
    // The map and its keys and values: 1 + 2 * KEYS items, the last key
    // of `again` being item MAX_ITEMS, refused before its value is read.
    const KEYS: u32 = (MAX_ITEMS as u32 - 2) / 2;
    let distinct = wide_map(KEYS, 0, &[]);
    match cbor::decode(&distinct) {
        Ok(Value::Map(entries)) => assert_eq!(entries.len(), KEYS as usize),
        other => panic!("{:?}", other.map(|_| "not a map")),
    }
    // The first key again, last.
    let again = wide_map(KEYS, 1, &[0x64, b'0', b'0', b'0', b'0', 0xf6]);
    assert_eq!(cbor::decode(&again), Err(CborError::DuplicateKey));
}
