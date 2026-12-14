//! Authorized keys (draft-atwood-mls-didwebvh-credential-01 §Conventions
//! and Definitions, "Authorized key").

use std::collections::{BTreeSet, HashMap};

use serde_json::{Map, Value};

/// An Ed25519 public key in the format of RFC 8032 §5.1.5: 32 bytes.
pub type PublicKey = [u8; 32];

/// The Ed25519-pub multicodec prefix, the varint 0xed: "the prefix 0xed
/// 0x01 followed by a 32-byte public key".
const ED25519_PUB_PREFIX: [u8; 2] = [0xed, 0x01];

/// The base58btc alphabet (Bitcoin's).
const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// The longest base58btc text worth decoding as an authorized key: 34
/// bytes need at most 47 digits. Anything longer cannot be one.
const MAX_ED25519_MULTIKEY_DIGITS: usize = 48;

/// The longest base58btc text decoded at all: -01 §did:webvh Profile,
/// Lengths: "Base58btc text ... that is longer than 4,096 characters after
/// its z multibase prefix MUST be rejected as not base58btc".
const MAX_BASE58_DIGITS: usize = 4096;

/// The public-key multicodecs an `updateKeys` element may carry, with the
/// key length where the type fixes it (-01 §did:webvh Profile, Parameters:
/// "a multikey-encoded public key"; any key type, Mark 2026-12-14 in bead
/// mimid-hehk.347).
///
/// Every row of the multicodec table (multiformats/multicodec `table.csv`
/// at f1592100) tagged `key` whose name ends in `-pub`. Not taken: the
/// `-pub-share` rows (a share of a threshold key, not a key), symmetric and
/// private keys, and `libp2p-key` and `cose-key-set`, which are not tagged
/// as public keys. Lengths: compressed points for the Weierstrass curves
/// (SEC 1 §2.3.3), RFC 8032 and RFC 7748 for Ed448 and X448, the
/// compressed BLS12-381 points of draft-irtf-cfrg-pairing-friendly-curves,
/// x-only for BIP 340, and the public key sizes of FIPS 203, 204 and 205.
/// `None`: the length depends on the key (RSA, SPKI, JWK, Lamport).
const PUBLIC_KEY_CODECS: &[(u64, Option<usize>)] = &[
    (0x40, None),         // pkix-pub
    (0xe7, Some(33)),     // secp256k1-pub
    (0xea, Some(48)),     // bls12_381-g1-pub
    (0xeb, Some(96)),     // bls12_381-g2-pub
    (0xec, Some(32)),     // x25519-pub
    (0xed, Some(32)),     // ed25519-pub
    (0xee, Some(144)),    // bls12_381-g1g2-pub
    (0xef, Some(32)),     // sr25519-pub
    (0x1200, Some(33)),   // p256-pub
    (0x1201, Some(49)),   // p384-pub
    (0x1202, Some(67)),   // p521-pub
    (0x1203, Some(57)),   // ed448-pub
    (0x1204, Some(56)),   // x448-pub
    (0x1205, None),       // rsa-pub
    (0x1206, Some(33)),   // sm2-pub
    (0x120b, Some(800)),  // mlkem-512-pub
    (0x120c, Some(1184)), // mlkem-768-pub
    (0x120d, Some(1568)), // mlkem-1024-pub
    (0x1210, Some(1312)), // mldsa-44-pub
    (0x1211, Some(1952)), // mldsa-65-pub
    (0x1212, Some(2592)), // mldsa-87-pub
    (0x1220, Some(32)),   // slhdsa-sha2-128s-pub
    (0x1221, Some(32)),   // slhdsa-shake-128s-pub
    (0x1222, Some(32)),   // slhdsa-sha2-128f-pub
    (0x1223, Some(32)),   // slhdsa-shake-128f-pub
    (0x1224, Some(48)),   // slhdsa-sha2-192s-pub
    (0x1225, Some(48)),   // slhdsa-shake-192s-pub
    (0x1226, Some(48)),   // slhdsa-sha2-192f-pub
    (0x1227, Some(48)),   // slhdsa-shake-192f-pub
    (0x1228, Some(64)),   // slhdsa-sha2-256s-pub
    (0x1229, Some(64)),   // slhdsa-shake-256s-pub
    (0x122a, Some(64)),   // slhdsa-sha2-256f-pub
    (0x122b, Some(64)),   // slhdsa-shake-256f-pub
    (0x1340, Some(32)),   // bip340-pub
    (0x1a14, None),       // lamport-sha3-512-pub
    (0x1a15, None),       // lamport-sha3-384-pub
    (0x1a16, None),       // lamport-sha3-256-pub
    (0xeb51, None),       // jwk_jcs-pub
];

/// The unsigned-varint (multiformats `unsigned-varint`, LEB128) encoding of
/// `code`: the only one, since the encoding must be minimal.
fn varint(mut code: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let low = (code & 0x7f).to_le_bytes()[0];
        code >>= 7;
        if code == 0 {
            out.push(low);
            return out;
        }
        out.push(low | 0x80);
    }
}

/// Whether `multibase` is a multikey-encoded public key (-01 §did:webvh
/// Profile, Parameters): `z`, then at most 4,096 base58btc digits whose
/// bytes are a public-key multicodec of [`PUBLIC_KEY_CODECS`] as a minimal
/// varint, then a key of that type's length, or of any nonzero length
/// where the type does not fix one. The key bytes are not checked to be a
/// valid key of the type (decision mimid-1wgh.383).
pub(crate) fn is_public_key_multikey(multibase: &str) -> bool {
    let Some(bytes) = multibase
        .strip_prefix('z')
        .and_then(|digits| decode_base58(digits, MAX_BASE58_DIGITS))
    else {
        return false;
    };
    PUBLIC_KEY_CODECS.iter().any(|&(code, len)| {
        bytes
            .strip_prefix(varint(code).as_slice())
            .is_some_and(|key| len.map_or(!key.is_empty(), |len| key.len() == len))
    })
}

/// Decodes base58btc `digits` (without the multibase `z`), refusing more
/// than `max` of them.
// ponytail: schoolbook base conversion, quadratic in the length: about
// 4,096 x 3,000 byte steps for the longest text -01 lets through, the
// bound its Lengths rule sets for exactly this cost. Upgrade: wider limbs
// (58^5 per step into u32 limbs) if a profile shows it.
fn decode_base58(digits: &str, max: usize) -> Option<Vec<u8>> {
    if digits.is_empty() || digits.len() > max {
        return None;
    }
    let mut little_endian: Vec<u8> = Vec::new();
    for c in digits.bytes() {
        let mut carry = u32::try_from(BASE58_ALPHABET.iter().position(|&a| a == c)?).ok()?;
        for byte in &mut little_endian {
            carry += u32::from(*byte) * 58;
            *byte = carry.to_le_bytes()[0];
            carry >>= 8;
        }
        while carry > 0 {
            little_endian.push(carry.to_le_bytes()[0]);
            carry >>= 8;
        }
    }
    let zeros = digits.bytes().take_while(|&c| c == b'1').count();
    little_endian.extend(std::iter::repeat_n(0, zeros));
    little_endian.reverse();
    Some(little_endian)
}

/// Encodes `bytes` as base58btc, without the multibase `z`.
pub(crate) fn encode_base58(bytes: &[u8]) -> String {
    let mut little_endian: Vec<u8> = Vec::new();
    for &byte in bytes {
        let mut carry = u32::from(byte);
        for digit in &mut little_endian {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58).to_le_bytes()[0];
            carry /= 58;
        }
        while carry > 0 {
            little_endian.push((carry % 58).to_le_bytes()[0]);
            carry /= 58;
        }
    }
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    std::iter::repeat_n('1', zeros)
        .chain(
            little_endian
                .iter()
                .rev()
                .map(|&d| char::from(BASE58_ALPHABET[usize::from(d)])),
        )
        .collect()
}

/// The `publicKeyMultibase` of an Ed25519 public key: `z`, then base58btc
/// of 0xed 0x01 and the key.
pub fn ed25519_multikey(key: &PublicKey) -> String {
    let mut bytes = ED25519_PUB_PREFIX.to_vec();
    bytes.extend_from_slice(key);
    format!("z{}", encode_base58(&bytes))
}

/// The key a `publicKeyMultibase` value gives, if it "begins with `z` and
/// base58btc-decodes to exactly 34 bytes, the prefix 0xed 0x01 followed by
/// a 32-byte public key". The 32 bytes are not checked to be a valid
/// curve point (decision mimid-1wgh.4.81.10).
pub fn decode_ed25519_multikey(multibase: &str) -> Option<PublicKey> {
    let bytes = decode_base58(multibase.strip_prefix('z')?, MAX_ED25519_MULTIKEY_DIGITS)?;
    let key = bytes.strip_prefix(&ED25519_PUB_PREFIX)?;
    key.try_into().ok()
}

/// Every map in `document`, the document itself included, by its `id`
/// made [`absolute`]: the candidates a reference can name. One walk, so
/// resolving every reference costs the document's size once, not once per
/// reference.
fn index_by_id<'a>(
    document: &'a Map<String, Value>,
    id: &str,
) -> HashMap<String, Vec<&'a Map<String, Value>>> {
    let mut index: HashMap<String, Vec<&Map<String, Value>>> = HashMap::new();
    let mut maps = vec![document];
    let mut arrays: Vec<&Vec<Value>> = Vec::new();
    loop {
        let values: Box<dyn Iterator<Item = &Value>> = if let Some(map) = maps.pop() {
            if let Some(key) = map
                .get("id")
                .and_then(Value::as_str)
                .and_then(|k| absolute(k, id))
            {
                index.entry(key).or_default().push(map);
            }
            Box::new(map.values())
        } else if let Some(array) = arrays.pop() {
            Box::new(array.iter())
        } else {
            return index;
        };
        for value in values {
            match value {
                Value::Object(map) => maps.push(map),
                Value::Array(array) => arrays.push(array),
                _ => {}
            }
        }
    }
}

/// The verification method a relationship entry gives: an embedded object,
/// or a reference resolved within the document whose maps `index` holds.
///
/// References: an absolute DID URL is compared as is; a relative
/// reference that is a bare fragment (`#key-1`) is resolved by appending
/// it to the document's `id`, as RFC 3986 §5.2 does for a fragment-only
/// reference. Other relative forms resolve to nothing (decision
/// mimid-1wgh.4.81.10). The reference is resolved against the whole
/// document (-01 §Conventions and Definitions, "Authorized key": "as
/// Section 3.3 of [W3C-CID] specifies", whose dereferencing for this media
/// type is the recursive search of W3C CID v1.0 §3.4): it names the map,
/// anywhere in the document, whose (equally resolved) `id` matches, such
/// as a method in `verificationMethod` or one embedded in another
/// verification relationship. Maps equal in value are one; two different
/// maps with one `id`, whose result §3.4 leaves undefined, resolve to
/// nothing.
fn resolve<'a>(
    entry: &'a Value,
    index: &HashMap<String, Vec<&'a Map<String, Value>>>,
    id: &str,
) -> Option<&'a Map<String, Value>> {
    match entry {
        Value::Object(method) => Some(method),
        Value::String(reference) => {
            let found = index.get(&absolute(reference, id)?)?;
            let method = *found.first()?;
            found.iter().all(|other| *other == method).then_some(method)
        }
        _ => None,
    }
}

/// A DID URL made absolute against the document's `id`.
fn absolute(reference: &str, id: &str) -> Option<String> {
    if reference.starts_with('#') {
        Some(format!("{id}{reference}"))
    } else if reference.starts_with("did:") {
        Some(reference.to_owned())
    } else {
        None
    }
}

/// The key `method` authorizes: `type` is `Multikey`, `controller` is the
/// document's `id`, and `publicKeyMultibase` is an Ed25519 multikey.
fn method_key(method: &Map<String, Value>, id: &str) -> Option<PublicKey> {
    if method.get("type").and_then(Value::as_str) != Some("Multikey")
        || method.get("controller").and_then(Value::as_str) != Some(id)
    {
        return None;
    }
    decode_ed25519_multikey(method.get("publicKeyMultibase")?.as_str()?)
}

/// Every authorized key of a DID document, sorted by key bytes and without
/// duplicates.
///
/// A verification method that fails a condition, a reference that does
/// not resolve, and an `authentication` member that is not an array
/// authorize no key; none of them makes the document invalid.
pub fn authorized_keys(document: &Value) -> BTreeSet<PublicKey> {
    let Some(document) = document.as_object() else {
        return BTreeSet::new();
    };
    let Some(id) = document.get("id").and_then(Value::as_str) else {
        return BTreeSet::new();
    };
    let Some(authentication) = document.get("authentication").and_then(Value::as_array) else {
        return BTreeSet::new();
    };
    let index = index_by_id(document, id);
    authentication
        .iter()
        .filter_map(|entry| resolve(entry, &index, id))
        .filter_map(|method| method_key(method, id))
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// RFC 8032 §7.1 TEST 1 public key.
    const TEST1: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

    fn hex(s: &str) -> PublicKey {
        let bytes: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        bytes.try_into().unwrap()
    }

    /// The did:key spec's Ed25519 example (`did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK`)
    /// decodes to 0xed01 and 32 key bytes; our encoder must reproduce it.
    #[test]
    fn multikey_round_trips_a_published_example() {
        let multikey = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let key = decode_ed25519_multikey(multikey).unwrap();
        assert_eq!(ed25519_multikey(&key), multikey);
    }

    #[test]
    fn multikey_shape_is_enforced() {
        let key = hex(TEST1);
        let good = ed25519_multikey(&key);
        assert_eq!(decode_ed25519_multikey(&good), Some(key));
        // Not z-prefixed.
        assert_eq!(decode_ed25519_multikey(&good[1..]), None);
        // Wrong multicodec (secp256k1-pub, 0xe7 0x01).
        let mut other = vec![0xe7, 0x01];
        other.extend_from_slice(&key);
        assert_eq!(
            decode_ed25519_multikey(&format!("z{}", encode_base58(&other))),
            None
        );
        // 33 key bytes.
        let mut long = ED25519_PUB_PREFIX.to_vec();
        long.extend_from_slice(&[1; 33]);
        assert_eq!(
            decode_ed25519_multikey(&format!("z{}", encode_base58(&long))),
            None
        );
        // Not base58 ('0' is not in the alphabet).
        assert_eq!(decode_ed25519_multikey("z0"), None);
    }

    /// The multicodec table's own examples: ed25519-pub 0xed is `ed 01`
    /// (did:key's `z6Mk`), p256-pub 0x1200 is `80 24` (did:key's `zDn`).
    #[test]
    fn varints_are_minimal_leb128() {
        assert_eq!(varint(0x40), [0x40]);
        assert_eq!(varint(0xed), [0xed, 0x01]);
        assert_eq!(varint(0x1200), [0x80, 0x24]);
        assert_eq!(varint(0xeb51), [0xd1, 0xd6, 0x03]);
    }

    fn multikey(prefix: &[u8], key: &[u8]) -> String {
        format!("z{}", encode_base58(&[prefix, key].concat()))
    }

    #[test]
    fn update_keys_must_be_public_key_multikeys() {
        let ed25519 = ed25519_multikey(&hex(TEST1));
        assert!(is_public_key_multikey(&ed25519));
        // A P-256 compressed point: 0x02 or 0x03, then 32 bytes.
        let p256 = multikey(&[0x80, 0x24], &[[0x02].as_slice(), &[7; 32]].concat());
        assert!(p256.starts_with("zDn"), "{p256}");
        assert!(is_public_key_multikey(&p256));
        // ML-DSA-87, the longest fixed-length key: within 4,096 digits.
        assert!(is_public_key_multikey(&multikey(
            &varint(0x1212),
            &[9; 2592]
        )));
        // RSA has no fixed length, but must hold something.
        assert!(is_public_key_multikey(&multikey(
            &varint(0x1205),
            &[1; 270]
        )));
        assert!(!is_public_key_multikey(&multikey(&varint(0x1205), &[])));

        // Not multibase base58btc.
        assert!(!is_public_key_multikey("not-a-multikey"));
        assert!(!is_public_key_multikey(&ed25519[1..]));
        assert!(!is_public_key_multikey(&format!("u{}", &ed25519[1..])));
        assert!(!is_public_key_multikey("z"));
        assert!(!is_public_key_multikey("z0OIl"));
        assert!(!is_public_key_multikey(""));
        // A multicodec that is not a public key: sha2-256 multihash, an
        // Ed25519 private key (ed25519-priv 0x1300), a key share.
        assert!(!is_public_key_multikey(&multikey(&[0x12, 0x20], &[5; 32])));
        assert!(!is_public_key_multikey(&multikey(
            &varint(0x1300),
            &[5; 32]
        )));
        assert!(!is_public_key_multikey(&multikey(
            &varint(0x130c),
            &[5; 48]
        )));
        // ed25519-pub with a wrong length.
        assert!(!is_public_key_multikey(&multikey(&[0xed, 0x01], &[5; 31])));
        assert!(!is_public_key_multikey(&multikey(&[0xed, 0x01], &[5; 33])));
        // A non-minimal varint for 0xed (ed 81 00).
        assert!(!is_public_key_multikey(&multikey(
            &[0xed, 0x81, 0x00],
            &[5; 32]
        )));
    }

    #[test]
    fn base58btc_past_4096_digits_is_refused() {
        assert!(decode_base58(&"2".repeat(4096), MAX_BASE58_DIGITS).is_some());
        assert!(decode_base58(&"2".repeat(4097), MAX_BASE58_DIGITS).is_none());
        // A key of a type with no fixed length, past the limit: an RSA key
        // of 3,100 bytes is about 4,230 digits.
        let long = multikey(&varint(0x1205), &[0xff; 3100]);
        assert!(long.len() - 1 > MAX_BASE58_DIGITS);
        assert!(!is_public_key_multikey(&long));
    }

    #[test]
    fn authorized_keys_follow_the_definition() {
        let id = "did:webvh:QmSCID:example.com";
        let k1 = hex(TEST1);
        let k2 = [2; 32];
        let k3 = [3; 32];
        let k4 = [4; 32];
        let document = json!({
            "id": id,
            "verificationMethod": [
                {"id": "#k1", "type": "Multikey", "controller": id,
                 "publicKeyMultibase": ed25519_multikey(&k1)},
                {"id": format!("{id}#k2"), "type": "Multikey", "controller": id,
                 "publicKeyMultibase": ed25519_multikey(&k2)},
                // Wrong controller: authorizes nothing.
                {"id": "#k3", "type": "Multikey", "controller": "did:example:other",
                 "publicKeyMultibase": ed25519_multikey(&k3)},
                // Not in authentication: authorizes nothing.
                {"id": "#k4", "type": "Multikey", "controller": id,
                 "publicKeyMultibase": ed25519_multikey(&k4)},
            ],
            "authentication": [
                "#k1",
                format!("{id}#k2"),
                "#k3",
                "#missing",
                "k1",
                {"id": "#k5", "type": "JsonWebKey", "controller": id,
                 "publicKeyMultibase": ed25519_multikey(&k4)},
                {"id": "#k6", "type": "Multikey", "controller": id,
                 "publicKeyMultibase": ed25519_multikey(&k2)},
                42
            ],
            "assertionMethod": ["#k4"]
        });
        let keys = authorized_keys(&document);
        assert_eq!(keys.into_iter().collect::<Vec<_>>(), vec![k2, k1]);
    }

    #[test]
    fn ambiguous_reference_authorizes_nothing() {
        let id = "did:webvh:QmSCID:example.com";
        let document = json!({
            "id": id,
            "verificationMethod": [
                {"id": "#k", "type": "Multikey", "controller": id,
                 "publicKeyMultibase": ed25519_multikey(&[1; 32])},
                {"id": format!("{id}#k"), "type": "Multikey", "controller": id,
                 "publicKeyMultibase": ed25519_multikey(&[2; 32])},
            ],
            "authentication": ["#k"]
        });
        assert!(authorized_keys(&document).is_empty());
    }

    /// -01 §Conventions and Definitions, "Authorized key": "A reference is
    /// resolved as Section 3.3 of [W3C-CID] specifies, against the whole
    /// document: it can name a verification method in verificationMethod or
    /// one embedded in another verification relationship."
    #[test]
    fn reference_resolves_to_a_method_embedded_in_another_relationship() {
        let id = "did:webvh:QmSCID:example.com";
        let embedded = |k: &str, key: &PublicKey| {
            json!({"id": k, "type": "Multikey", "controller": id,
                   "publicKeyMultibase": ed25519_multikey(key)})
        };
        let document = json!({
            "id": id,
            "assertionMethod": [embedded("#a", &[1; 32])],
            "capabilityInvocation": [embedded(&format!("{id}#b"), &[2; 32])],
            // The same method embedded twice is one method, not two.
            "keyAgreement": [embedded("#c", &[3; 32])],
            "capabilityDelegation": [embedded("#c", &[3; 32])],
            "authentication": ["#a", format!("{id}#b"), "#c"]
        });
        assert_eq!(
            authorized_keys(&document).into_iter().collect::<Vec<_>>(),
            vec![[1; 32], [2; 32], [3; 32]]
        );
        // W3C CID v1.0 §3.4 searches every map, not only the relationships.
        let document = json!({
            "id": id,
            "extension": {"nested": [embedded("#d", &[4; 32])]},
            "authentication": ["#d"]
        });
        assert_eq!(
            authorized_keys(&document).into_iter().collect::<Vec<_>>(),
            vec![[4; 32]]
        );
        // Two different methods with one id stay ambiguous wherever they sit.
        let document = json!({
            "id": id,
            "verificationMethod": [embedded("#k", &[1; 32])],
            "assertionMethod": [embedded("#k", &[2; 32])],
            "authentication": ["#k"]
        });
        assert!(authorized_keys(&document).is_empty());
    }

    #[test]
    fn malformed_documents_authorize_nothing() {
        assert!(authorized_keys(&json!("x")).is_empty());
        assert!(authorized_keys(&json!({"authentication": []})).is_empty());
        assert!(authorized_keys(&json!({"id": "did:x", "authentication": {}})).is_empty());
    }
}
