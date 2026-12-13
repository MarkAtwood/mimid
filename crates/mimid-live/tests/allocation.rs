//! The decoder reserves nothing a frame's own octets cannot justify
//! (bead mimid-hehk.11): a count that just fits what is left of the
//! input, at every nesting level, costs no allocation before its items
//! are read. mimid-frontend decodes with the same [`cbor::decode`], so
//! this covers its codec too.
//!
//! Its own test binary, with one test, so the counting allocator sees
//! only this test's allocations.

#![forbid(unsafe_code)]

use std::alloc::System;

use mimid_live::cbor::{self, CborError, MAX_DEPTH};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// The octets after the heads in each hostile frame.
const PAD: usize = 1024 * 1024;

/// What decoding `frame` allocated, and its result.
fn allocated(frame: &[u8]) -> (usize, Result<cbor::Value, CborError>) {
    let region = Region::new(GLOBAL);
    let result = cbor::decode(frame);
    let change = region.change();
    let grown = usize::try_from(change.bytes_reallocated.max(0)).unwrap_or(usize::MAX);
    (change.bytes_allocated + grown, result)
}

/// `levels` heads of `major` (4 or 5) with a four-octet count, each
/// declaring as many items as octets follow it, then [`PAD`] octets of
/// `0xff`, an indefinite-length break the decoder refuses at the first
/// item.
fn nested(major: u8, levels: usize) -> Vec<u8> {
    let mut frame = Vec::new();
    for level in 0..levels {
        let left = (levels - level - 1) * 5 + PAD;
        frame.push((major << 5) | 26);
        frame.extend(u32::try_from(left).unwrap().to_be_bytes());
    }
    frame.extend(std::iter::repeat_n(0xff, PAD));
    frame
}

#[test]
fn a_count_that_just_fits_reserves_nothing_before_its_items() {
    // One array, one map, then each nested as deep as accepted: before
    // the fix each head reserved its count times the size of a Value
    // (24 octets or more), many times the frame.
    for (what, frame) in [
        ("array", nested(4, 1)),
        ("map", nested(5, 1)),
        ("nested arrays", nested(4, MAX_DEPTH)),
        ("nested maps", nested(5, MAX_DEPTH)),
    ] {
        let (bytes, result) = allocated(&frame);
        assert_eq!(result, Err(CborError::Indefinite), "{what}");
        assert!(
            bytes < 64 * 1024,
            "{what}: a {} octet frame allocated {bytes} octets",
            frame.len()
        );
    }

    // A byte string and a text whose length is exactly what is left are
    // read; one octet more is refused as truncated before any buffer is
    // made.
    for head in [0x5a, 0x7a] {
        let mut at = vec![head];
        at.extend(u32::try_from(PAD).unwrap().to_be_bytes());
        at.extend(std::iter::repeat_n(b'a', PAD));
        let (bytes, result) = allocated(&at);
        assert!(result.is_ok(), "{head:02x} at the limit");
        assert!(bytes < 2 * PAD, "{head:02x}: {bytes} octets for {PAD}");

        let mut past = vec![head];
        past.extend(u32::try_from(PAD + 1).unwrap().to_be_bytes());
        past.extend(std::iter::repeat_n(b'a', PAD));
        let (bytes, result) = allocated(&past);
        assert_eq!(result, Err(CborError::Truncated), "{head:02x} past it");
        assert!(bytes < 1024, "{head:02x}: {bytes} octets for a refusal");
    }
}
