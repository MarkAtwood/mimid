//! Comparison codes and device fingerprints: the digits two people read
//! to each other to check who they are talking to
//! (docs/design/identity-trust.md §3).
//!
//! draft-atwood-mls-didwebvh-credential-01 §Comparing Identities defines
//! both, as decision mimid-1wgh.206 chose them first; its §7.4 test vectors
//! are this module's fixtures. The arithmetic is Signal's, byte for byte
//! (libsignal commit b248c7c0, `rust/protocol/src/fingerprint.rs`,
//! `Fingerprint::get_fingerprint` and `get_encoded_string`):
//!
//! ```text
//! h = SHA-512(version || key || id || key)
//! repeat ITERATIONS - 1 times: h = SHA-512(h || key)
//! half = for i in 0..6: (big-endian h[5i .. 5i+5]) mod 100000, as 5 digits
//! ```
//!
//! mimid's inputs:
//!
//! - [`user_half`]: version 0x6D01, `key` the did:webvh SCID as its
//!   [`SCID_LEN`] ASCII octets, `id` the user URI in its RFC 3986 normal
//!   form ([`crate::uri::normalized_uri`]), UTF-8. Two halves make a
//!   [`ComparisonCode`] ([`comparison_code`]), the lesser first as
//!   libsignal's `DisplayableFingerprint` orders them, so both sides see
//!   the same 60 digits.
//! - [`device_fingerprint`]: version 0x6D02, `key` the leaf's
//!   SignaturePublicKey in its RFC 9420 TLS encoding (§2.1.2 length
//!   prefix included), `id` the normalized user URI.
//! - [`client_id`]: a record key for a device, not something people
//!   compare.
//!
//! Each half is a pure function of the octets it hashes, so
//! [`user_half`] and [`device_fingerprint`] keep the halves they compute
//! in per-user caches keyed by exactly those octets (version, `key`,
//! normalized `id`), selected by `id`, the user the half is over. Each
//! is bounded by [`cache::PER_USER_CAPACITY`] entries and never
//! invalidated (bead mimid-7n7n.25, decision mimid-1wgh.219). The
//! process keeps caches for the running users' contacts, at most
//! [`cache::max_cached_users`] for the users running, so each running
//! user's contacts have caches of their own; filling one user's cache
//! evicts only within it (bead mimid-hehk.290). Every caller, the store,
//! IRC and JMAP alike, shares the users' caches.
//! [`comparison_code`] only orders two halves and costs nothing.
//!
//! The fixtures are `tests/fixtures/fingerprint/`: a Python oracle that
//! first reproduces libsignal's version-1 vector, then prints mimid's.
//!
//! # Limitations
//!
//! - No scannable (QR) form: libsignal's `ScannableFingerprint` protobuf
//!   has no counterpart in IRC or JMAP (identity-trust.md §3.3).
//! - The limits on the user URI ([`FingerprintError::EmptyUri`],
//!   [`MAX_USER_URI_LEN`]) and on the key ([`MAX_SIGNATURE_KEY_LEN`]) are
//!   mimid's; the draft sets none.
//! - A half not in its user's cache costs [`ITERATIONS`] SHA-512
//!   computations; one in it costs two locks and map lookups: the user's
//!   cache, then the entry in it. [`cache`] has the caches' own
//!   limitations.

use std::fmt;
use std::sync::LazyLock;

use sha2::{Digest, Sha256, Sha512};

use crate::uri::normalized_uri;

pub mod cache;

#[cfg(test)]
use cache::HalfCache;
use cache::Inputs;

/// The users' caches [`cached_half`] reads and fills (bead
/// mimid-hehk.290).
static CACHE: LazyLock<cache::UserCaches> =
    LazyLock::new(|| cache::UserCaches::new(cache::max_cached_users(1), cache::PER_USER_CAPACITY));

/// SHA-512 rounds per half: Signal's value (libsignal fingerprint.rs
/// `fingerprint_test_v1`; NumericFingerprintGenerator.java, "5200 > 112
/// bits").
pub const ITERATIONS: u32 = 5200;

/// Digits in one half and in a device fingerprint.
pub const HALF_DIGITS: usize = 30;

/// Digits in a two-sided comparison code.
pub const CODE_DIGITS: usize = 2 * HALF_DIGITS;

/// Digits per rendered group.
pub const GROUP_DIGITS: usize = 5;

/// The length of a did:webvh SCID: 46 base58btc characters (mls-didwebvh
/// `heads::MAX_SCID_LENGTH`). Signal's layout has no length prefixes and
/// is unambiguous only because `key` has a fixed length, so any other
/// length is refused (identity-trust.md §3.2).
pub const SCID_LEN: usize = 46;

/// The longest user URI accepted, in octets, before normalization: the
/// URI length RFC 9110 §4.1 recommends every recipient support, which
/// mimi-protocol's `uri_template::MAX_URL_LEN` also takes. INVENTED, NOT
/// FROM SPEC (decision mimid-1wgh.206).
pub const MAX_USER_URI_LEN: usize = 8000;

/// The longest SignaturePublicKey accepted, in octets without its length
/// prefix: room for ML-DSA-87's 2,592-octet keys, and short enough that
/// the TLS length prefix is at most two octets. INVENTED, NOT FROM SPEC
/// (decision mimid-1wgh.206).
pub const MAX_SIGNATURE_KEY_LEN: usize = 4096;

/// Version for the per-user half: 0x6D ("m"), 1. Not Signal's 0x0000, so a
/// mimid code and a Signal code over the same octets never coincide
/// (draft-atwood-mls-didwebvh-credential-01 §The Comparison Code).
const USER_VERSION: [u8; 2] = [0x6D, 0x01];

/// Version for the device fingerprint
/// (draft-atwood-mls-didwebvh-credential-01 §Device Fingerprints).
const DEVICE_VERSION: [u8; 2] = [0x6D, 0x02];

/// The prefix hashed before a key's octets for [`client_id`], NUL
/// included. INVENTED, NOT FROM SPEC (decision mimid-1wgh.206).
const CLIENT_ID_PREFIX: &[u8] = b"mimid client\0";

/// Octets of the SHA-256 digest kept by [`client_id`].
const CLIENT_ID_OCTETS: usize = 16;

/// The base58btc alphabet (Bitcoin's), the only characters an SCID has.
const BASE58BTC: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Why no half was computed, so that a half is never computed over an
/// input no real identity has. The SCID refusals are
/// draft-atwood-mls-didwebvh-credential-01 §The Comparison Code's ("An
/// SCID that is not 46 characters of the base58btc alphabet ... MUST NOT
/// be used"); the rest are mimid's own: INVENTED, NOT FROM SPEC (decision
/// mimid-1wgh.206).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FingerprintError {
    /// The SCID is not [`SCID_LEN`] octets long.
    #[error("SCID is {len} octets, not {SCID_LEN}")]
    ScidLength {
        /// Its length in octets.
        len: usize,
    },
    /// The SCID has a character outside the base58btc alphabet.
    #[error("SCID is not base58btc")]
    ScidAlphabet,
    /// The user URI is empty.
    #[error("user URI is empty")]
    EmptyUri,
    /// The user URI is longer than [`MAX_USER_URI_LEN`].
    #[error("user URI is {len} octets, over {MAX_USER_URI_LEN}")]
    UriTooLong {
        /// Its length in octets.
        len: usize,
    },
    /// The signature key is empty.
    #[error("signature key is empty")]
    EmptySignatureKey,
    /// The signature key is longer than [`MAX_SIGNATURE_KEY_LEN`].
    #[error("signature key is {len} octets, over {MAX_SIGNATURE_KEY_LEN}")]
    SignatureKeyTooLong {
        /// Its length in octets.
        len: usize,
    },
}

/// Thirty decimal digits: one side's half of a comparison code, or a
/// device fingerprint. Displays as six groups of five digits separated
/// by spaces.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Half([u8; HALF_DIGITS]);

impl Half {
    /// The 30 digits, ungrouped.
    pub fn digits(&self) -> &str {
        std::str::from_utf8(&self.0).expect("a half holds ASCII digits")
    }

    /// The first group of five digits, which names a device in commands
    /// (identity-trust.md §3.3).
    pub fn first_group(&self) -> &str {
        &self.digits()[..GROUP_DIGITS]
    }
}

impl fmt::Display for Half {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_groups(f, self.digits())
    }
}

impl fmt::Debug for Half {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Half({})", self.digits())
    }
}

/// Sixty decimal digits: two [`Half`]s, the lesser first, the same on
/// both sides. Displays as twelve groups of five digits separated by
/// spaces.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ComparisonCode([u8; CODE_DIGITS]);

impl ComparisonCode {
    /// The 60 digits, ungrouped.
    pub fn digits(&self) -> &str {
        std::str::from_utf8(&self.0).expect("a code holds ASCII digits")
    }

    /// Three rows of four groups each, as Signal lays the code out and
    /// IRC shows it (identity-trust.md §3.3).
    pub fn rows(&self) -> [String; 3] {
        const ROW: usize = CODE_DIGITS / 3;
        let digits = self.digits();
        std::array::from_fn(|i| grouped(&digits[i * ROW..(i + 1) * ROW]))
    }
}

impl fmt::Display for ComparisonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_groups(f, self.digits())
    }
}

impl fmt::Debug for ComparisonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ComparisonCode({})", self.digits())
    }
}

/// A device's record key: 26 lowercase base32 characters. INVENTED, NOT
/// FROM SPEC (decision mimid-1wgh.206).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct ClientId(String);

impl ClientId {
    /// The 26 characters.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One side's half of the comparison code: version 0x6D01 over `scid`
/// (the 46 base58btc characters as ASCII) and `user_uri` in its RFC 3986
/// normal form. A half depends only on its owner, so every viewer
/// computes the same one.
///
/// # Errors
///
/// [`FingerprintError::ScidLength`] or [`FingerprintError::ScidAlphabet`]
/// for an SCID that is not 46 base58btc characters;
/// [`FingerprintError::EmptyUri`] or [`FingerprintError::UriTooLong`] for
/// a user URI that is empty or over [`MAX_USER_URI_LEN`] octets.
pub fn user_half(scid: &str, user_uri: &str) -> Result<Half, FingerprintError> {
    if scid.len() != SCID_LEN {
        return Err(FingerprintError::ScidLength { len: scid.len() });
    }
    if !scid.bytes().all(|b| BASE58BTC.contains(&b)) {
        return Err(FingerprintError::ScidAlphabet);
    }
    let uri = checked_uri(user_uri)?;
    Ok(cached_half(USER_VERSION, scid.as_bytes(), uri.as_bytes()))
}

/// The comparison code of two halves (from [`user_half`]): the lesser
/// first (libsignal fingerprint.rs `DisplayableFingerprint`), so the
/// argument order does not matter.
pub fn comparison_code(a: &Half, b: &Half) -> ComparisonCode {
    let (first, second) = if a < b { (a, b) } else { (b, a) };
    let mut digits = [0; CODE_DIGITS];
    digits[..HALF_DIGITS].copy_from_slice(&first.0);
    digits[HALF_DIGITS..].copy_from_slice(&second.0);
    ComparisonCode(digits)
}

/// A device's fingerprint: version 0x6D02 over `signature_key` (the
/// SignaturePublicKey's octets, without a length prefix; this function
/// adds the RFC 9420 §2.1.2 prefix) and `user_uri` in its RFC 3986
/// normal form. The same key presented for another user has another
/// fingerprint.
///
/// # Errors
///
/// [`FingerprintError::EmptySignatureKey`] or
/// [`FingerprintError::SignatureKeyTooLong`] for a key that is empty or
/// over [`MAX_SIGNATURE_KEY_LEN`] octets; [`FingerprintError::EmptyUri`]
/// or [`FingerprintError::UriTooLong`] as for [`user_half`].
pub fn device_fingerprint(signature_key: &[u8], user_uri: &str) -> Result<Half, FingerprintError> {
    let key = tls_encoded_key(signature_key)?;
    let uri = checked_uri(user_uri)?;
    Ok(cached_half(DEVICE_VERSION, &key, uri.as_bytes()))
}

/// A device's record key: the first 16 octets of
/// SHA-256("mimid client" || 0x00 || `signature_key`), in RFC 4648
/// base32, lowercase, without padding. `signature_key` is the
/// SignaturePublicKey's octets without a length prefix. Any length
/// hashes, so nothing is refused; a key [`device_fingerprint`] refuses
/// still has an id.
pub fn client_id(signature_key: &[u8]) -> ClientId {
    let digest = Sha256::new()
        .chain_update(CLIENT_ID_PREFIX)
        .chain_update(signature_key)
        .finalize();
    ClientId(base32_lower(&digest[..CLIENT_ID_OCTETS]))
}

/// [`signal_half`] through the cache of the user `id` names, keyed by
/// exactly its arguments.
fn cached_half(version: [u8; 2], key: &[u8], id: &[u8]) -> Half {
    CACHE.get_or_compute(Inputs::new(version, key, id), || {
        signal_half(version, key, id)
    })
}

#[cfg(test)]
thread_local! {
    /// How many halves [`signal_half`] has computed on this thread: a
    /// test's own count, whatever other tests do to [`CACHE`].
    static COMPUTED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// libsignal `Fingerprint::get_fingerprint` and `get_encoded_string` with
/// the version as an argument: [`ITERATIONS`] rounds of SHA-512, then six
/// five-octet big-endian chunks, each mod 100000.
fn signal_half(version: [u8; 2], key: &[u8], id: &[u8]) -> Half {
    #[cfg(test)]
    COMPUTED.with(|n| n.set(n.get() + 1));
    let mut hash = Sha512::new()
        .chain_update(version)
        .chain_update(key)
        .chain_update(id)
        .chain_update(key)
        .finalize();
    for _ in 1..ITERATIONS {
        hash = Sha512::new()
            .chain_update(hash)
            .chain_update(key)
            .finalize();
    }
    let mut digits = [0; HALF_DIGITS];
    // libsignal reads six 5-octet chunks of the 64-octet hash.
    let (chunks, _) = hash.as_chunks::<5>();
    let (outs, _) = digits.as_chunks_mut::<GROUP_DIGITS>();
    for (chunk, out) in chunks.iter().zip(outs) {
        let n = chunk.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b)) % 100_000;
        out.copy_from_slice(format!("{n:05}").as_bytes());
    }
    Half(digits)
}

/// The user URI's normal form, after the length checks.
fn checked_uri(user_uri: &str) -> Result<std::borrow::Cow<'_, str>, FingerprintError> {
    if user_uri.is_empty() {
        return Err(FingerprintError::EmptyUri);
    }
    if user_uri.len() > MAX_USER_URI_LEN {
        return Err(FingerprintError::UriTooLong {
            len: user_uri.len(),
        });
    }
    Ok(normalized_uri(user_uri))
}

/// `key` as an RFC 9420 `opaque<V>`: the §2.1.2 variable-size length,
/// minimal, then the octets. [`MAX_SIGNATURE_KEY_LEN`] keeps the length
/// in one or two octets.
fn tls_encoded_key(key: &[u8]) -> Result<Vec<u8>, FingerprintError> {
    const _: () = assert!(MAX_SIGNATURE_KEY_LEN < 1 << 14);
    if key.is_empty() {
        return Err(FingerprintError::EmptySignatureKey);
    }
    if key.len() > MAX_SIGNATURE_KEY_LEN {
        return Err(FingerprintError::SignatureKeyTooLong { len: key.len() });
    }
    let mut out = Vec::with_capacity(key.len() + 2);
    match u8::try_from(key.len()) {
        Ok(len) if len < 1 << 6 => out.push(len),
        _ => {
            let len = u16::try_from(key.len()).expect("bounded by MAX_SIGNATURE_KEY_LEN");
            out.extend_from_slice(&(0x4000 | len).to_be_bytes());
        }
    }
    out.extend_from_slice(key);
    Ok(out)
}

/// RFC 4648 §6 base32, lowercase, no padding.
fn base32_lower(octets: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity(octets.len().div_ceil(5) * 8);
    let mut buffer = 0u32;
    let mut bits = 0;
    for &octet in octets {
        buffer = (buffer << 8) | u32::from(octet);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// `digits` in groups of [`GROUP_DIGITS`] separated by single spaces.
fn grouped(digits: &str) -> String {
    let mut out = String::with_capacity(digits.len() + digits.len() / GROUP_DIGITS);
    for (i, group) in digits.as_bytes().chunks(GROUP_DIGITS).enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(std::str::from_utf8(group).expect("ASCII digits"));
    }
    out
}

fn write_groups(f: &mut fmt::Formatter<'_>, digits: &str) -> fmt::Result {
    f.write_str(&grouped(digits))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// fingerprint_gen.py's output: `name value` per line.
    const VECTORS: &str = include_str!("../tests/fixtures/fingerprint/fingerprint_gen.out");

    fn vector(name: &str) -> &'static str {
        VECTORS
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
            .unwrap_or_else(|| panic!("no vector {name}"))
    }

    fn unhex(name: &str) -> Vec<u8> {
        hex::decode(vector(name)).expect("hex vector")
    }

    /// libsignal b248c7c0 fingerprint.rs `fingerprint_test_v1`, copied
    /// from the source, not from the oracle: the arithmetic is Signal's.
    #[test]
    fn libsignal_version_1_vector() {
        let alice_key =
            hex::decode("0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868")
                .expect("hex");
        let bob_key =
            hex::decode("05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b")
                .expect("hex");
        let alice = signal_half([0, 0], &alice_key, b"+14152222222");
        let bob = signal_half([0, 0], &bob_key, b"+14153333333");
        let expected = "300354477692869396892869876765458257569162576843440918079131";
        assert_eq!(comparison_code(&alice, &bob).digits(), expected);
        assert_eq!(comparison_code(&bob, &alice).digits(), expected);
        assert_eq!(vector("libsignal_v1_code"), expected);
        assert_eq!(alice.digits(), vector("libsignal_v1_alice_half"));
        assert_eq!(bob.digits(), vector("libsignal_v1_bob_half"));
    }

    #[test]
    fn user_halves_and_code_match_the_oracle() {
        let a = user_half(vector("scid_a"), vector("uri_a")).expect("half");
        let b = user_half(vector("scid_b"), vector("uri_b")).expect("half");
        assert_eq!(a.digits(), vector("user_half_a"));
        assert_eq!(b.digits(), vector("user_half_b"));
        assert_eq!(comparison_code(&a, &b).digits(), vector("comparison_code"));
    }

    #[test]
    fn code_is_the_same_from_both_sides() {
        let a = user_half(vector("scid_a"), vector("uri_a")).expect("half");
        let b = user_half(vector("scid_b"), vector("uri_b")).expect("half");
        assert_eq!(comparison_code(&a, &b), comparison_code(&b, &a));
        assert_eq!(comparison_code(&a, &a).digits(), a.digits().repeat(2));
    }

    #[test]
    fn utf8_uri_matches_the_oracle() {
        let uri = String::from_utf8(unhex("uri_utf8_hex")).expect("UTF-8");
        assert!(!uri.is_ascii());
        let half = user_half(vector("scid_a"), &uri).expect("half");
        assert_eq!(half.digits(), vector("user_half_a_utf8"));
    }

    #[test]
    fn device_fingerprints_match_the_oracle() {
        let ed = unhex("ed25519_key");
        let p256 = unhex("p256_key");
        assert_eq!(ed.len(), 32);
        assert_eq!(p256.len(), 65, "two-octet TLS length prefix");
        assert_eq!(
            device_fingerprint(&ed, vector("uri_a"))
                .expect("fp")
                .digits(),
            vector("device_ed25519_a")
        );
        assert_eq!(
            device_fingerprint(&p256, vector("uri_b"))
                .expect("fp")
                .digits(),
            vector("device_p256_b")
        );
        assert_eq!(client_id(&ed).as_str(), vector("client_id_ed25519"));
        assert_eq!(client_id(&p256).as_str(), vector("client_id_p256"));
    }

    #[test]
    fn same_key_for_another_user_has_another_fingerprint() {
        let ed = unhex("ed25519_key");
        assert_ne!(
            device_fingerprint(&ed, vector("uri_a")).expect("fp"),
            device_fingerprint(&ed, vector("uri_b")).expect("fp")
        );
    }

    #[test]
    fn versions_separate_user_and_device_halves() {
        // The same octets as SCID and as key give different digits.
        let scid = vector("scid_a");
        let as_user = user_half(scid, vector("uri_a")).expect("half");
        let as_device = signal_half(DEVICE_VERSION, scid.as_bytes(), b"mimi://a.example/u/alice");
        assert_ne!(as_user, as_device);
    }

    #[test]
    fn uri_is_normalized() {
        let scid = vector("scid_a");
        let ed = unhex("ed25519_key");
        let plain = user_half(scid, "mimi://a.example/u/x").expect("half");
        assert_eq!(
            user_half(scid, "MIMI://A.example/u/x").expect("half"),
            plain
        );
        assert_eq!(
            user_half(scid, "mimi://a.example/u/%78").expect("half"),
            plain
        );
        assert_ne!(
            user_half(scid, "mimi://a.example/u/X").expect("half"),
            plain
        );
        assert_eq!(
            device_fingerprint(&ed, "MIMI://A.EXAMPLE/u/x").expect("fp"),
            device_fingerprint(&ed, "mimi://a.example/u/x").expect("fp")
        );
    }

    #[test]
    fn rendering() {
        let a = user_half(vector("scid_a"), vector("uri_a")).expect("half");
        let b = user_half(vector("scid_b"), vector("uri_b")).expect("half");
        let code = comparison_code(&a, &b);
        let text = code.to_string();
        let groups: Vec<&str> = text.split(' ').collect();
        assert_eq!(groups.len(), 12);
        assert!(
            groups
                .iter()
                .all(|g| g.len() == 5 && g.bytes().all(|c| c.is_ascii_digit()))
        );
        assert_eq!(text.replace(' ', ""), code.digits());
        let rows = code.rows();
        assert_eq!(rows.join(" "), text);
        assert!(rows.iter().all(|r| r.split(' ').count() == 4));
        let half = a.to_string();
        assert_eq!(half.split(' ').count(), 6);
        assert_eq!(half.replace(' ', ""), a.digits());
        assert_eq!(a.first_group(), &a.digits()[..5]);
        assert_eq!(
            comparison_code(
                &Half(*b"000010000200003000040000500006"),
                &Half(*b"100001000020000300004000050000")
            )
            .to_string(),
            "00001 00002 00003 00004 00005 00006 10000 10000 20000 30000 40000 50000"
        );
    }

    #[test]
    fn scid_must_be_46_base58btc_characters() {
        let scid = vector("scid_a");
        let uri = vector("uri_a");
        assert_eq!(
            user_half(&scid[..45], uri),
            Err(FingerprintError::ScidLength { len: 45 })
        );
        assert_eq!(
            user_half(&format!("{scid}1"), uri),
            Err(FingerprintError::ScidLength { len: 47 })
        );
        assert_eq!(
            user_half("", uri),
            Err(FingerprintError::ScidLength { len: 0 })
        );
        // 0, O, I and l are not base58btc; nor is a NUL or a non-ASCII
        // character that keeps the octet count at 46.
        for bad in ['0', 'O', 'I', 'l', '\0', '-'] {
            let scid = format!("{bad}{}", &scid[1..]);
            assert_eq!(
                user_half(&scid, uri),
                Err(FingerprintError::ScidAlphabet),
                "{bad:?}"
            );
        }
        let scid = format!("\u{e9}{}", &scid[2..]);
        assert_eq!(scid.len(), SCID_LEN);
        assert_eq!(user_half(&scid, uri), Err(FingerprintError::ScidAlphabet));
    }

    #[test]
    fn uri_limits() {
        let scid = vector("scid_a");
        let ed = unhex("ed25519_key");
        assert_eq!(user_half(scid, ""), Err(FingerprintError::EmptyUri));
        assert_eq!(device_fingerprint(&ed, ""), Err(FingerprintError::EmptyUri));
        let prefix = "mimi://a.example/u/";
        let at_limit = format!("{prefix}{}", "x".repeat(MAX_USER_URI_LEN - prefix.len()));
        assert!(user_half(scid, &at_limit).is_ok());
        let over = format!("{at_limit}x");
        assert_eq!(
            user_half(scid, &over),
            Err(FingerprintError::UriTooLong {
                len: MAX_USER_URI_LEN + 1
            })
        );
        assert_eq!(
            device_fingerprint(&ed, &over),
            Err(FingerprintError::UriTooLong {
                len: MAX_USER_URI_LEN + 1
            })
        );
        // Bidi, zero-width and NUL characters are data: they change the
        // digits and nothing else.
        let plain = user_half(scid, "mimi://a.example/u/x").expect("half");
        for odd in ["\u{202e}", "\u{200b}", "\0"] {
            let half = user_half(scid, &format!("mimi://a.example/u/x{odd}")).expect("half");
            assert_ne!(half, plain);
        }
    }

    #[test]
    fn signature_key_limits() {
        let uri = vector("uri_a");
        assert_eq!(
            device_fingerprint(&[], uri),
            Err(FingerprintError::EmptySignatureKey)
        );
        assert!(device_fingerprint(&vec![7; MAX_SIGNATURE_KEY_LEN], uri).is_ok());
        assert_eq!(
            device_fingerprint(&vec![7; MAX_SIGNATURE_KEY_LEN + 1], uri),
            Err(FingerprintError::SignatureKeyTooLong {
                len: MAX_SIGNATURE_KEY_LEN + 1
            })
        );
    }

    /// RFC 9420 §2.1.2's examples within the limit, and the boundary
    /// between one- and two-octet lengths.
    #[test]
    fn tls_length_prefix() {
        assert_eq!(tls_encoded_key(&[1; 37]).expect("key")[..1], [0x25]);
        assert_eq!(tls_encoded_key(&[1; 63]).expect("key")[..1], [0x3f]);
        assert_eq!(tls_encoded_key(&[1; 64]).expect("key")[..2], [0x40, 0x40]);
        assert_eq!(
            tls_encoded_key(&[1; MAX_SIGNATURE_KEY_LEN]).expect("key")[..2],
            [0x50, 0x00]
        );
    }

    fn computed() -> u64 {
        COMPUTED.with(std::cell::Cell::get)
    }

    /// Through the user's cache: the second computation of a half
    /// over the same inputs, and of a URI with the same normal form, is
    /// a hit. The URI is this test's own, so no other test fills its
    /// entry first.
    #[test]
    fn second_user_half_is_a_cache_hit() {
        let scid = vector("scid_a");
        let uri = "mimi://cache-hit.example/u/alice";
        let before = computed();
        let first = user_half(scid, uri).expect("half");
        assert_eq!(computed(), before + 1, "first computation misses");
        let second = user_half(scid, uri).expect("half");
        assert_eq!(computed(), before + 1, "second computation hits");
        assert_eq!(first, second);
        let normal = user_half(scid, "MIMI://Cache-Hit.example/u/%61lice").expect("half");
        assert_eq!(computed(), before + 1, "same normal form hits");
        assert_eq!(normal, first);
        assert_eq!(
            first,
            signal_half(USER_VERSION, scid.as_bytes(), uri.as_bytes())
        );
    }

    #[test]
    fn second_device_fingerprint_is_a_cache_hit() {
        let ed = unhex("ed25519_key");
        let uri = "mimi://cache-hit.example/u/device";
        let before = computed();
        let first = device_fingerprint(&ed, uri).expect("fp");
        let second = device_fingerprint(&ed, uri).expect("fp");
        assert_eq!(computed(), before + 1);
        assert_eq!(first, second);
        let key = tls_encoded_key(&ed).expect("key");
        assert_eq!(first, signal_half(DEVICE_VERSION, &key, uri.as_bytes()));
    }

    /// One user's activity fills only that user's cache: another user's
    /// entries stay hits, and every result is the uncached computation's
    /// (bead mimid-hehk.290).
    #[test]
    fn one_users_fill_does_not_evict_another_users_entries() {
        let alice = "mimi://cache-isolation.example/u/alice";
        let bob = "mimi://cache-isolation.example/u/bob";
        let scid = vector("scid_a");
        let ed = unhex("ed25519_key");
        let bob_user = user_half(scid, bob).expect("half");
        let bob_device = device_fingerprint(&ed, bob).expect("fp");
        // One past Alice's bound: her oldest entry is evicted, Bob's are
        // in another user's cache.
        for n in 0..=cache::PER_USER_CAPACITY {
            device_fingerprint(&n.to_be_bytes(), alice).expect("fp");
        }
        let after_fill = computed();
        let user_again = user_half(scid, bob).expect("half");
        let device_again = device_fingerprint(&ed, bob).expect("fp");
        assert_eq!(computed(), after_fill, "bob's entries are still cached");
        assert_eq!(user_again, bob_user);
        assert_eq!(device_again, bob_device);
        // A hit and an evicted entry both give the uncached result.
        let bob_key = tls_encoded_key(&ed).expect("key");
        assert_eq!(
            bob_user,
            signal_half(USER_VERSION, scid.as_bytes(), bob.as_bytes())
        );
        assert_eq!(
            bob_device,
            signal_half(DEVICE_VERSION, &bob_key, bob.as_bytes())
        );
        let after_bob = computed();
        let first_alice = device_fingerprint(&0u64.to_be_bytes(), alice).expect("fp");
        assert_eq!(computed(), after_bob + 1, "alice's oldest was evicted");
        let alice_key = tls_encoded_key(&0u64.to_be_bytes()).expect("key");
        assert_eq!(
            first_alice,
            signal_half(DEVICE_VERSION, &alice_key, alice.as_bytes())
        );
    }

    /// Each field of the key changed alone misses, and every result,
    /// hit or miss, is the uncached computation's, octet for octet.
    #[test]
    fn each_input_alone_misses_and_matches_uncached() {
        let cache = HalfCache::new(cache::PER_USER_CAPACITY);
        let scid = vector("scid_a").as_bytes();
        let other_scid = vector("scid_b").as_bytes();
        let uri = vector("uri_a").as_bytes();
        let other_uri = vector("uri_b").as_bytes();
        let cases: [([u8; 2], &[u8], &[u8]); 4] = [
            (USER_VERSION, scid, uri),
            (DEVICE_VERSION, scid, uri),
            (USER_VERSION, other_scid, uri),
            (USER_VERSION, scid, other_uri),
        ];
        for (i, (version, key, id)) in cases.into_iter().enumerate() {
            let before = computed();
            let half = cache.get_or_compute(Inputs::new(version, key, id), || {
                signal_half(version, key, id)
            });
            assert_eq!(computed(), before + 1, "case {i} misses");
            assert_eq!(cache.len(), i + 1);
            let uncached = signal_half(version, key, id);
            assert_eq!(half.digits().as_bytes(), uncached.digits().as_bytes());
        }
        for (version, key, id) in cases {
            let before = computed();
            let half = cache.get_or_compute(Inputs::new(version, key, id), || {
                signal_half(version, key, id)
            });
            assert_eq!(computed(), before, "a repeat hits");
            assert_eq!(half, signal_half(version, key, id));
        }
    }

    /// The cache never holds more than [`cache::PER_USER_CAPACITY`] entries, and
    /// evicts the least recently used.
    #[test]
    fn cache_is_bounded_least_recently_used_first() {
        let cache = HalfCache::new(cache::PER_USER_CAPACITY);
        let half = Half(*b"000000000000000000000000000000");
        let inputs = |n: usize| Inputs::new(USER_VERSION, &n.to_be_bytes(), b"id");
        for n in 0..cache::PER_USER_CAPACITY {
            cache.get_or_compute(inputs(n), || half);
        }
        assert_eq!(cache.len(), cache::PER_USER_CAPACITY);
        // Entry 0 used again, so entry 1 is now the least recently used.
        cache.get_or_compute(inputs(0), || unreachable!("cached"));
        cache.get_or_compute(inputs(cache::PER_USER_CAPACITY), || half);
        assert_eq!(cache.len(), cache::PER_USER_CAPACITY);
        assert!(cache.contains(&inputs(0)));
        assert!(!cache.contains(&inputs(1)));
        assert!(cache.contains(&inputs(2)));
        assert!(cache.contains(&inputs(cache::PER_USER_CAPACITY)));
        for n in cache::PER_USER_CAPACITY + 1..3 * cache::PER_USER_CAPACITY {
            cache.get_or_compute(inputs(n), || half);
        }
        assert_eq!(cache.len(), cache::PER_USER_CAPACITY);
        let empty = HalfCache::new(0);
        empty.get_or_compute(inputs(0), || half);
        assert_eq!(empty.len(), 0);
    }

    /// Each user's cache holds at most [`cache::PER_USER_CAPACITY`]
    /// entries and evicts its own least recently used (bead
    /// mimid-hehk.290).
    #[test]
    fn each_users_cache_is_bounded_least_recently_used_first() {
        let caches = cache::UserCaches::new(cache::max_cached_users(1), cache::PER_USER_CAPACITY);
        let half = Half(*b"000000000000000000000000000000");
        let alice = b"mimi://a.example/u/alice";
        let bob = b"mimi://b.example/u/bob";
        let inputs = |n: usize| Inputs::new(USER_VERSION, &n.to_be_bytes(), alice);
        let bob_inputs = |n: usize| Inputs::new(USER_VERSION, &n.to_be_bytes(), bob);
        for n in 0..cache::PER_USER_CAPACITY {
            caches.get_or_compute(inputs(n), || half);
        }
        assert_eq!(caches.user_len(alice), cache::PER_USER_CAPACITY);
        // Entry 0 used again, so entry 1 is now the least recently used.
        caches.get_or_compute(inputs(0), || unreachable!("cached"));
        caches.get_or_compute(inputs(cache::PER_USER_CAPACITY), || half);
        assert_eq!(caches.user_len(alice), cache::PER_USER_CAPACITY);
        assert!(caches.user_contains(alice, &inputs(0)));
        assert!(!caches.user_contains(alice, &inputs(1)));
        assert!(caches.user_contains(alice, &inputs(2)));
        assert!(caches.user_contains(alice, &inputs(cache::PER_USER_CAPACITY)));
        // Bob's cache has a full capacity of its own beside Alice's.
        for n in 0..cache::PER_USER_CAPACITY {
            caches.get_or_compute(bob_inputs(n), || half);
        }
        assert_eq!(caches.user_len(bob), cache::PER_USER_CAPACITY);
        assert_eq!(caches.user_len(alice), cache::PER_USER_CAPACITY);
        assert!(caches.user_contains(alice, &inputs(0)));
        assert!(caches.user_contains(bob, &bob_inputs(0)));
    }

    /// The process keeps at most [`cache::max_cached_users`] for the
    /// running users, the least recently used user's dropped whole.
    #[test]
    fn the_users_caches_are_bounded_least_recently_used_first() {
        let caches = cache::UserCaches::new(2, 4);
        let half = Half(*b"000000000000000000000000000000");
        let alice = b"mimi://a.example/u/alice".as_slice();
        let bob = b"mimi://b.example/u/bob".as_slice();
        let carol = b"mimi://c.example/u/carol".as_slice();
        let inputs = |user: &[u8], n: usize| Inputs::new(USER_VERSION, &n.to_be_bytes(), user);
        caches.get_or_compute(inputs(alice, 0), || half);
        caches.get_or_compute(inputs(bob, 0), || half);
        caches.get_or_compute(inputs(alice, 1), || half);
        caches.get_or_compute(inputs(carol, 0), || half);
        assert_eq!(caches.user_count(), 2);
        assert!(caches.user_contains(alice, &inputs(alice, 0)));
        assert!(caches.user_contains(alice, &inputs(alice, 1)));
        assert!(!caches.user_contains(bob, &inputs(bob, 0)));
        assert!(caches.user_contains(carol, &inputs(carol, 0)));
    }

    /// The user-cache bound is computed from the users running, and a
    /// smaller one drops the least recently used users' caches at once
    /// (bead mimid-hehk.290).
    #[test]
    fn the_users_cache_bound_follows_the_running_users() {
        assert_eq!(
            cache::max_cached_users(0),
            cache::CACHED_USERS_PER_RUNNING_USER
        );
        assert_eq!(
            cache::max_cached_users(1),
            cache::CACHED_USERS_PER_RUNNING_USER
        );
        assert_eq!(
            cache::max_cached_users(3),
            3 * cache::CACHED_USERS_PER_RUNNING_USER
        );
        let caches = cache::UserCaches::new(2, 4);
        let half = Half(*b"000000000000000000000000000000");
        let alice = b"mimi://a.example/u/alice".as_slice();
        let bob = b"mimi://b.example/u/bob".as_slice();
        let inputs = |user: &[u8], n: usize| Inputs::new(USER_VERSION, &n.to_be_bytes(), user);
        caches.get_or_compute(inputs(alice, 0), || half);
        caches.get_or_compute(inputs(bob, 0), || half);
        caches.get_or_compute(inputs(alice, 1), || half);
        caches.set_max_users(1);
        assert_eq!(caches.user_count(), 1);
        assert!(caches.user_contains(alice, &inputs(alice, 0)));
        assert!(caches.user_contains(alice, &inputs(alice, 1)));
        assert!(!caches.user_contains(bob, &inputs(bob, 0)));
        caches.set_max_users(0);
        assert_eq!(caches.user_count(), 0);
        caches.get_or_compute(inputs(alice, 2), || half);
        assert_eq!(caches.user_count(), 0, "no user cache is kept at zero");
    }

    /// What a hit saves: `cargo test --release -p mimid-agent-core
    /// cache_timing -- --ignored --nocapture`. Ignored, as timings are
    /// not results.
    #[test]
    #[ignore = "timing, run by hand"]
    fn cache_timing() {
        const HITS: u32 = 1000;
        let scid = vector("scid_a");
        let uri = "mimi://cache-timing.example/u/alice";
        let start = std::time::Instant::now();
        user_half(scid, uri).expect("half");
        let miss = start.elapsed();
        let start = std::time::Instant::now();
        for _ in 0..HITS {
            user_half(scid, uri).expect("half");
        }
        let hit = start.elapsed() / HITS;
        println!("miss {miss:?}, hit {hit:?}");
        assert!(hit < miss);
    }

    /// RFC 4648 §10's base32 vectors, lowercased and unpadded.
    #[test]
    fn base32_rfc4648_vectors() {
        // spellchecker:off
        for (input, output) in [
            ("", ""),
            ("f", "my"),
            ("fo", "mzxq"),
            ("foo", "mzxw6"),
            ("foob", "mzxw6yq"),
            ("fooba", "mzxw6ytb"),
            ("foobar", "mzxw6ytboi"),
            // spellchecker:on
        ] {
            assert_eq!(base32_lower(input.as_bytes()), output);
        }
        assert_eq!(client_id(&[]).as_str().len(), 26);
    }
}
