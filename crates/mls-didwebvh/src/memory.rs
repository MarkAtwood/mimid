//! What a [`VerifiedLog`](crate::VerifiedLog) and a
//! [`LogPrefix`](crate::LogPrefix) take in memory, counted from the
//! values their verification built, so that a cache can weigh each by
//! its own size rather than by the most a log of its length could take
//! (bead mimid-hehk.328; decisions mimid-1wgh.227, mimid-1wgh.228).
//! INVENTED, NOT FROM SPEC.
//!
//! The count follows the layout of std's collections and serde_json's
//! `Value` (without its `preserve_order` and `arbitrary_precision`
//! features, which mimid does not turn on): a `String` holds as many
//! octets as its length (serde_json and `Clone` both allocate exactly);
//! a `Vec` its capacity, which is its length after a `Clone` and at most
//! the next power of two, never under four, after a parse that pushed
//! one element at a time; a `BTreeMap` B-tree nodes of eleven slots, of
//! which every node but the root built by insertion holds at least five.
//! Checked against a counting allocator (the program of bead
//! mimid-hehk.321, extended): the count is exact for strings, arrays, a
//! real DID document and the hostile shapes (nested one-member objects,
//! flat arrays), and over by up to half for an object of more than
//! eleven members, whose nodes are fuller than the fewest; never under.

use std::mem::{align_of, size_of};

use serde_json::Value;

/// Key-value slots in one of std's B-tree nodes (`CAPACITY`, 2B - 1 with
/// B = 6).
const BTREE_CAPACITY: usize = 11;

/// The fewest pairs in a B-tree node other than the root, when the tree
/// was built by inserting only (B - 1): a split leaves at least five on
/// each side.
const BTREE_MIN_LEN: usize = 5;

/// How a collection was built, which decides its spare capacity.
#[derive(Clone, Copy)]
pub(crate) enum Built {
    /// By `Clone` or by collecting an iterator of known length: capacity
    /// equals length.
    Cloned,
    /// By a parse that pushed one element at a time: capacity at most the
    /// next power of two, never under four.
    Parsed,
}

/// The capacity a `Vec` of `len` elements has, built as `built` says.
fn capacity(len: usize, built: Built) -> usize {
    match (len, built) {
        (0, _) => 0,
        (_, Built::Cloned) => len,
        (_, Built::Parsed) => len.checked_next_power_of_two().unwrap_or(len).max(4),
    }
}

/// Octets of a `Vec` of `len` elements of `size` octets, built as `built`
/// says.
pub(crate) fn vec(len: usize, size: usize, built: Built) -> usize {
    capacity(len, built).saturating_mul(size)
}

/// Octets a `Vec<String>` holds outside itself.
pub(crate) fn strings(strings: &[String], built: Built) -> usize {
    vec(strings.len(), size_of::<String>(), built)
        .saturating_add(strings.iter().map(String::len).sum())
}

/// Octets of the nodes of a `BTreeMap` of `len` pairs whose key and value
/// take `slot` octets together, not counting what the keys and values
/// hold outside themselves.
pub(crate) fn btree(len: usize, slot: usize) -> usize {
    let pointer = size_of::<usize>();
    // A node: its parent pointer, its index in the parent and its length
    // (two u16), the slots; an internal node also its edges.
    let leaf = (pointer + 4 + BTREE_CAPACITY * slot).next_multiple_of(align_of::<usize>());
    let edges = (BTREE_CAPACITY + 1) * pointer;
    if len == 0 {
        return 0;
    }
    if len <= BTREE_CAPACITY {
        return leaf;
    }
    // ponytail: counts every non-root node at its fewest pairs, so up to
    // half again over a tree whose nodes are fuller (measured: 1.2x for
    // keys in order, 1.44x shuffled); exact would need the tree's shape,
    // which std does not show.
    let nodes = 1 + len / BTREE_MIN_LEN;
    // Each internal node has at least six children.
    let internal = nodes / (BTREE_MIN_LEN + 1) + 1;
    nodes.saturating_mul(leaf).saturating_add(internal * edges)
}

/// Octets `value` holds outside itself, built as `built` says.
pub(crate) fn json(value: &Value, built: Built) -> usize {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
        Value::String(s) => s.len(),
        Value::Array(values) => values.iter().fold(
            vec(values.len(), size_of::<Value>(), built),
            |sum, value| sum.saturating_add(json(value, built)),
        ),
        Value::Object(map) => map.iter().fold(
            btree(map.len(), size_of::<String>() + size_of::<Value>()),
            |sum, (key, value)| {
                sum.saturating_add(key.len())
                    .saturating_add(json(value, built))
            },
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-counted on x86-64 (24-octet `String`, 32-octet `Value`): a
    /// leaf node is 8 + 4 + 11 x 56 = 628 octets, aligned to 632.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn a_small_document_is_counted_by_hand() {
        let value: Value = serde_json::from_str(r#"{"a":[1,"xy"],"b":"c"}"#).expect("JSON");
        let leaf = 632;
        // The map's leaf, keys "a" and "b", the array's four slots of
        // 32 octets after a parse (two after a clone), "xy" and "c".
        assert_eq!(json(&value, Built::Parsed), leaf + 2 + 4 * 32 + 2 + 1);
        assert_eq!(json(&value, Built::Cloned), leaf + 2 + 2 * 32 + 2 + 1);
        assert_eq!(json(&Value::Null, Built::Parsed), 0);
    }

    #[test]
    fn capacities_follow_how_the_vec_was_built() {
        assert_eq!(capacity(0, Built::Parsed), 0);
        assert_eq!(capacity(1, Built::Parsed), 4);
        assert_eq!(capacity(5, Built::Parsed), 8);
        assert_eq!(capacity(5, Built::Cloned), 5);
        assert_eq!(capacity(usize::MAX, Built::Parsed), usize::MAX);
    }

    /// One node up to eleven pairs; past that, at least one node for each
    /// five pairs.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn btree_nodes_grow_with_their_pairs() {
        assert_eq!(btree(0, 56), 0);
        assert_eq!(btree(1, 56), 632);
        assert_eq!(btree(11, 56), 632);
        assert!(btree(12, 56) >= 2 * 632);
        assert!(btree(1000, 56) >= 1000 / 5 * 632);
        // A set of 32-octet keys: 8 + 4 + 11 x 32 = 364, aligned to 368.
        assert_eq!(btree(3, 32), 368);
    }
}
