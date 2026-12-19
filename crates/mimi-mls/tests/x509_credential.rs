//! The `x509` credential of RFC 9420 §5.3 (`mimi_mls::x509`, bead
//! mimid-7yn7.4.1.2): its codec, the binding of the end entity to the
//! LeafNode's `signature_key`, and validation against a caller's
//! anchors.
//!
//! The certificates come from Python `cryptography`
//! (tests/fixtures/x509/generate.py, PROVENANCE beside it), and OpenSSL
//! 3.0 `verify` agrees on the valid and expired chains. The TLS framing
//! around them is encoded here by hand from the presentation language of
//! §5.3 and §2.1.2, with byte-by-byte comments. Each valid encoding is
//! decoded, compared, re-encoded and required to be byte-identical.

use mimi_mls::x509::{
    ChainProblem, MAX_CERTIFICATE_LEN, MAX_CERTIFICATES, TrustStore, X509Credential, X509Error,
    check_successor, is_user_uri,
};

/// 2026-06-01T00:00:00Z: inside every end entity's validity but the
/// expired one's (generate.py).
const NOW: u64 = 1_780_272_000;
/// 2025-06-01T00:00:00Z: before the end entities' notBefore, 2026-01-01.
const BEFORE: u64 = 1_748_736_000;
/// 2026-02-01T00:00:00Z: inside expired.der's validity.
const BEFORE_EXPIRY: u64 = 1_769_904_000;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/x509/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The Ed25519 public key of a fixture end entity: the last 32 octets of
/// its subjectPublicKeyInfo, `30 2a 30 05 06 03 2b 65 70 03 21 00` then
/// the key (RFC 8410 §4), found by that prefix in the DER.
fn ed25519_key(der: &[u8]) -> Vec<u8> {
    const PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let at = der
        .windows(PREFIX.len())
        .position(|w| w == PREFIX)
        .expect("an Ed25519 SPKI");
    der[at + PREFIX.len()..at + PREFIX.len() + 32].to_vec()
}

/// The anchor ec-root and, if `with_intermediate`, the intermediate ec-int.
fn ec_trust(with_intermediate: bool) -> TrustStore {
    let intermediates = if with_intermediate {
        vec![fixture("ec-int.der")]
    } else {
        vec![]
    };
    TrustStore::new(&[fixture("ec-root.der")], &intermediates).expect("trust store")
}

/// alice.der then ec-int.der as a whole RFC 9420 §5.3 `Credential`.
fn alice_credential_bytes() -> Vec<u8> {
    let alice = fixture("alice.der");
    let int = fixture("ec-int.der");
    // The hand-written lengths below hold for these files.
    assert_eq!((alice.len(), int.len()), (381, 424));
    let mut out = vec![
        0x00, 0x02, // credential_type: x509 (RFC 9420 §17.4)
        0x43, 0x29, // certificates<V>: 0b01 prefix, 0x0329 = 809 =
        //             2 + 381 + 2 + 424 octets follow
        0x41, 0x7d, // cert_data<V> of the end entity: 0x017d = 381
    ];
    out.extend_from_slice(&alice);
    out.extend_from_slice(&[0x41, 0xa8]); // cert_data<V>: 0x01a8 = 424
    out.extend_from_slice(&int);
    out
}

#[test]
fn the_fixtures_are_the_ones_provenance_names() {
    use sha2::{Digest, Sha256};
    let provenance = String::from_utf8(fixture("PROVENANCE")).expect("UTF-8");
    let mut rows = 0;
    for line in provenance.lines().filter(|l| !l.starts_with('#')) {
        let mut fields = line.split_whitespace();
        let (Some(digest), Some(name), None) = (fields.next(), fields.next(), fields.next()) else {
            panic!("malformed row: {line}");
        };
        let actual: String = Sha256::digest(fixture(name))
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(actual, digest, "{name}");
        rows += 1;
    }
    let dir = format!("{}/tests/fixtures/x509", env!("CARGO_MANIFEST_DIR"));
    let files = std::fs::read_dir(dir).expect("dir").count();
    assert_eq!(rows + 1, files, "every file but PROVENANCE has a row");
}

#[test]
fn a_hand_encoded_credential_decodes_compares_and_reencodes_identically() {
    let bytes = alice_credential_bytes();
    let credential = X509Credential::decode(&bytes).expect("decode");
    let certificates: Vec<&[u8]> = credential
        .certificates()
        .iter()
        .map(|c| c.cert_data())
        .collect();
    assert_eq!(
        certificates,
        [fixture("alice.der").as_slice(), &fixture("ec-int.der")]
    );
    assert_eq!(
        credential.user_uri().as_deref(),
        Some("mimi://a.example/u/alice")
    );
    assert_eq!(credential.encode(), bytes);
}

#[test]
fn the_rsa_sizing_chain_decodes_and_validates() {
    let leaf = fixture("rsa-leaf.der");
    let int = fixture("rsa-int.der");
    assert_eq!((leaf.len(), int.len()), (931, 1394));
    let mut bytes = vec![
        0x00, 0x02, // credential_type: x509
        0x49, 0x19, // certificates<V>: 0x0919 = 2329 = 2 + 931 + 2 + 1394
        0x43, 0xa3, // cert_data<V>: 0x03a3 = 931
    ];
    bytes.extend_from_slice(&leaf);
    bytes.extend_from_slice(&[0x45, 0x72]); // cert_data<V>: 0x0572 = 1394
    bytes.extend_from_slice(&int);
    let credential = X509Credential::decode(&bytes).expect("decode");
    assert_eq!(credential.encode(), bytes);
    let trust = TrustStore::new(&[fixture("rsa-root.der")], &[]).expect("trust");
    assert_eq!(credential.validate(&trust, NOW), Ok(()));
    assert_eq!(
        credential.user_uri().as_deref(),
        Some("mimi://a.example/u/alice")
    );
    credential
        .check_binding(&ed25519_key(&leaf))
        .expect("bound to its own key");
}

#[test]
fn the_binding_is_to_the_end_entity_key_and_nothing_else() {
    let credential = X509Credential::decode(&alice_credential_bytes()).expect("decode");
    let alice_key = ed25519_key(&fixture("alice.der"));
    assert_eq!(credential.check_binding(&alice_key), Ok(()));
    // RFC 9420 §5.3: another key is a MUST violation.
    let bob_key = ed25519_key(&fixture("bob.der"));
    assert_eq!(
        credential.check_binding(&bob_key),
        Err(X509Error::KeyMismatch)
    );
    // A prefix or an extension of the key is not the key.
    assert_eq!(
        credential.check_binding(&alice_key[..31]),
        Err(X509Error::KeyMismatch)
    );
    let mut longer = alice_key.clone();
    longer.push(0);
    assert_eq!(
        credential.check_binding(&longer),
        Err(X509Error::KeyMismatch)
    );
    // A P-256 end entity is not the suite's Ed25519 (decision
    // mimid-1wgh.191).
    let p256 = X509Credential::new(vec![fixture("ec-int.der")]).expect("decode");
    assert_eq!(p256.check_binding(&alice_key), Err(X509Error::NotEd25519));
}

#[test]
fn a_path_is_found_through_the_credential_the_store_or_both() {
    let alice = fixture("alice.der");
    let int = fixture("ec-int.der");
    let root = fixture("ec-root.der");
    let presented = X509Credential::new(vec![alice.clone(), int.clone()]).expect("decode");
    assert_eq!(presented.validate(&ec_trust(false), NOW), Ok(()));
    // §5.3: "A chain MAY omit any non-leaf certificates that supported
    // peers are known to already possess."
    let alone = X509Credential::new(vec![alice.clone()]).expect("decode");
    assert_eq!(alone.validate(&ec_trust(true), NOW), Ok(()));
    assert!(matches!(
        alone.validate(&ec_trust(false), NOW),
        Err(ChainProblem::Untrusted { .. } | ChainProblem::UntrustedPolicy(_))
    ));
    // The anchor itself at the end of the chain is harmless.
    let with_root = X509Credential::new(vec![alice, int, root]).expect("decode");
    assert_eq!(with_root.validate(&ec_trust(false), NOW), Ok(()));
}

#[test]
fn dates_are_judged_at_the_time_the_caller_gives() {
    let expired =
        X509Credential::new(vec![fixture("expired.der"), fixture("ec-int.der")]).expect("decode");
    assert_eq!(expired.validate(&ec_trust(false), BEFORE_EXPIRY), Ok(()));
    assert_eq!(
        expired.validate(&ec_trust(false), NOW),
        Err(ChainProblem::Expired { index: 0 })
    );
    let alice =
        X509Credential::new(vec![fixture("alice.der"), fixture("ec-int.der")]).expect("decode");
    assert_eq!(
        alice.validate(&ec_trust(false), BEFORE),
        Err(ChainProblem::NotYetValid { index: 0 })
    );
}

#[test]
fn a_chain_to_an_unconfigured_anchor_is_untrusted() {
    let untrusted = X509Credential::new(vec![fixture("untrusted.der")]).expect("decode");
    assert!(matches!(
        untrusted.validate(&ec_trust(true), NOW),
        Err(ChainProblem::Untrusted { .. } | ChainProblem::UntrustedPolicy(_))
    ));
    // Presenting the other root does not make it an anchor.
    let with_root = X509Credential::new(vec![fixture("untrusted.der"), fixture("other-root.der")])
        .expect("decode");
    assert!(matches!(
        with_root.validate(&ec_trust(true), NOW),
        Err(ChainProblem::Untrusted { .. } | ChainProblem::UntrustedPolicy(_))
    ));
    // Its own anchor validates it.
    let other = TrustStore::new(&[fixture("other-root.der")], &[]).expect("trust");
    assert_eq!(untrusted.validate(&other, NOW), Ok(()));
}

#[test]
fn a_chain_is_limited_to_max_certificates() {
    assert_eq!(MAX_CERTIFICATES, 5);
    let deep: Vec<Vec<u8>> = [
        "deep-leaf",
        "deep-int5",
        "deep-int4",
        "deep-int3",
        "deep-int2",
    ]
    .iter()
    .map(|name| fixture(&format!("{name}.der")))
    .collect();
    // At the limit: five certificates decode.
    let at_limit = X509Credential::new(deep.clone()).expect("five certificates");
    // One past it, by constructor and by decoder.
    let mut past = deep.clone();
    past.push(fixture("deep-int1.der"));
    assert_eq!(
        X509Credential::new(past.clone()).unwrap_err(),
        X509Error::TooManyCertificates
    );
    let mut content = Vec::new();
    for der in &past {
        let [high, low] = u16::try_from(der.len()).expect("short").to_be_bytes();
        content.extend_from_slice(&[0x40 | high, low]);
        content.extend_from_slice(der);
    }
    let [high, low] = u16::try_from(content.len()).expect("short").to_be_bytes();
    let mut bytes = vec![0x00, 0x02, 0x40 | high, low];
    bytes.extend_from_slice(&content);
    assert_eq!(
        X509Credential::decode(&bytes).unwrap_err(),
        X509Error::TooManyCertificates
    );
    // The five-certificate chain still needs deep-int1 to reach the
    // anchor, which would make a path of six: not found.
    let trust =
        TrustStore::new(&[fixture("ec-root.der")], &[fixture("deep-int1.der")]).expect("trust");
    assert!(matches!(
        at_limit.validate(&trust, NOW),
        Err(ChainProblem::Untrusted { .. } | ChainProblem::UntrustedPolicy(_))
    ));
}

#[test]
fn malformed_encodings_are_refused() {
    let good = alice_credential_bytes();
    // Empty: no end entity.
    assert_eq!(
        X509Credential::decode(&[0x00, 0x02, 0x00]).unwrap_err(),
        X509Error::Empty
    );
    assert_eq!(X509Credential::new(vec![]).unwrap_err(), X509Error::Empty);
    // Another credential type: basic (0x0001).
    assert_eq!(
        X509Credential::decode(&[0x00, 0x01, 0x00]).unwrap_err(),
        X509Error::NotX509(1)
    );
    // Trailing bytes after the Credential.
    let mut trailing = good.clone();
    trailing.push(0x00);
    assert_eq!(
        X509Credential::decode(&trailing).unwrap_err(),
        X509Error::TrailingBytes
    );
    // Truncated, at every length short of the whole.
    for cut in 0..good.len() {
        assert!(
            X509Credential::decode(&good[..cut]).is_err(),
            "a credential cut at {cut} decoded"
        );
    }
    // RFC 9420 §2.1.2: an empty vector in two octets (0x40 0x00) is not
    // minimal; the prefix 0b11 is reserved.
    assert_eq!(
        X509Credential::decode(&[0x00, 0x02, 0x40, 0x00]).unwrap_err(),
        X509Error::NonMinimalLength
    );
    assert_eq!(
        X509Credential::decode(&[0x00, 0x02, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            .unwrap_err(),
        X509Error::NonMinimalLength
    );
    // A cert_data that is not DER at all, with a null byte and invalid UTF-8.
    assert_eq!(
        X509Credential::decode(&[0x00, 0x02, 0x03, 0x02, 0x00, 0xff]).unwrap_err(),
        X509Error::NotDer { index: 0 }
    );
}

#[test]
fn non_canonical_der_and_trailing_bytes_inside_cert_data_are_refused() {
    // alice.der with its outer length in one octet too many (X.690
    // §10.1), from generate.py.
    let noncanonical = fixture("alice-noncanonical.der");
    assert!(matches!(
        X509Credential::new(vec![noncanonical]).unwrap_err(),
        X509Error::NotDer { index: 0 } | X509Error::NonCanonicalDer { index: 0 }
    ));
    let mut trailing = fixture("alice.der");
    trailing.push(0x00);
    assert_eq!(
        X509Credential::new(vec![trailing]).unwrap_err(),
        X509Error::NotDer { index: 0 }
    );
    // The intermediate with a trailing byte, at index 1.
    let mut int = fixture("ec-int.der");
    int.extend_from_slice(&[0x05, 0x00]);
    assert_eq!(
        X509Credential::new(vec![fixture("alice.der"), int]).unwrap_err(),
        X509Error::NotDer { index: 1 }
    );
}

#[test]
fn cert_data_length_is_limited() {
    assert_eq!(MAX_CERTIFICATE_LEN, 16 * 1024);
    // At the limit the length passes and the content is judged (zeros are
    // not DER); one past it is refused before its octets are read.
    let at_limit = [
        &[0x00, 0x02, 0x80, 0x00, 0x40, 0x04][..], // certificates<V>: 16388
        &[0x80, 0x00, 0x40, 0x00][..],             // cert_data<V>: 16384
        &[0u8; MAX_CERTIFICATE_LEN][..],
    ]
    .concat();
    assert_eq!(
        X509Credential::decode(&at_limit).unwrap_err(),
        X509Error::NotDer { index: 0 }
    );
    let past = [
        &[0x00, 0x02, 0x80, 0x00, 0x40, 0x05][..], // certificates<V>: 16389
        &[0x80, 0x00, 0x40, 0x01][..],             // cert_data<V>: 16385
        &[0u8; MAX_CERTIFICATE_LEN + 1][..],
    ]
    .concat();
    assert_eq!(
        X509Credential::decode(&past).unwrap_err(),
        X509Error::CertificateTooLong {
            index: 0,
            length: MAX_CERTIFICATE_LEN + 1
        }
    );
    // A huge declared length with nothing behind it.
    assert!(X509Credential::decode(&[0x00, 0x02, 0xbf, 0xff, 0xff, 0xff]).is_err());
}

#[test]
fn the_user_uri_is_the_one_mimi_user_uri_among_the_uri_sans() {
    let user = |name: &str| {
        X509Credential::new(vec![fixture(&format!("{name}.der"))])
            .expect("decode")
            .user_uri()
    };
    // Decision mimid-1wgh.187 as refined 2026-12-02: user-only binds.
    assert_eq!(user("alice").as_deref(), Some("mimi://a.example/u/alice"));
    // draft-mahy-mimi-identity-05 §6.1's shape: a client URI beside the
    // user's handle binds the user; the client URI plays no part.
    assert_eq!(
        user("device-user").as_deref(),
        Some("mimi://a.example/u/alice")
    );
    // A URI SAN that is not a MIMI URI is ignored too.
    assert_eq!(
        user("two-uris").as_deref(),
        Some("mimi://a.example/u/alice")
    );
    // A client URI alone, two different user URIs, or no URI at all name
    // no user.
    assert_eq!(user("device-only"), None);
    assert_eq!(user("two-users"), None);
    assert_eq!(user("no-uri"), None);
    // U+202E inside an IA5String: the extension does not decode, and is
    // dropped, not the certificate.
    assert_eq!(user("bidi-raw"), None);
    // U+200B percent-encoded is ASCII, and a different URI: matching it to
    // alice's is the caller's normalization, which does not decode it.
    assert_eq!(
        user("zwsp-pct").as_deref(),
        Some("mimi://a.example/u/ali%E2%80%8Bce")
    );
    // The path verifier finds the undecodable SAN malformed.
    let bidi = X509Credential::new(vec![fixture("bidi-raw.der")]).expect("decode");
    assert!(matches!(
        bidi.validate(&ec_trust(true), NOW),
        Err(ChainProblem::Untrusted { .. } | ChainProblem::UntrustedPolicy(_))
    ));
    // A path that validates but names no user is a problem of its own.
    for name in ["device-only", "two-users", "no-uri"] {
        let credential =
            X509Credential::new(vec![fixture(&format!("{name}.der"))]).expect("decode");
        assert_eq!(
            credential.validate(&ec_trust(true), NOW),
            Err(ChainProblem::NoUserUri),
            "{name}"
        );
    }
    for name in ["device-user", "two-uris"] {
        let credential =
            X509Credential::new(vec![fixture(&format!("{name}.der"))]).expect("decode");
        assert_eq!(credential.validate(&ec_trust(true), NOW), Ok(()), "{name}");
    }
}

#[test]
fn is_user_uri_takes_only_user_uris() {
    assert!(is_user_uri("mimi://a.example/u/alice"));
    for not in [
        "mimi://a.example/d/SvPfLlwBQi-6oddVRrkqpw/04c7",
        "mimi://a.example/r/room",
        "mimi://a.example/u/",
        "mimi:///u/alice",
        "mimi://a.example/u/alice/x",
        "mimi://a.example/u/alice?x",
        "https://a.example/u/alice",
        "",
    ] {
        assert!(!is_user_uri(not), "{not}");
    }
}

#[test]
fn a_successor_presents_the_same_uri_sans_and_stays_x509() {
    let content = |names: &[&str]| -> Vec<u8> {
        let credential = X509Credential::new(
            names
                .iter()
                .map(|name| fixture(&format!("{name}.der")))
                .collect(),
        )
        .expect("decode");
        // The Credential without its type and outer length: OpenMLS's
        // serialized content.
        credential.encode()[4..].to_vec()
    };
    let x509 = 0x0002;
    let basic = 0x0001;
    let alice = content(&["alice", "ec-int"]);
    // Another chain for the same URI is a successor.
    let other_chain = content(&["untrusted"]);
    assert_eq!(
        check_successor((x509, &alice), (x509, &other_chain)),
        Ok(())
    );
    assert_eq!(
        check_successor((x509, &alice), (x509, &content(&["bob"]))),
        Err(X509Error::NotASuccessor)
    );
    assert_eq!(
        check_successor((x509, &alice), (x509, &content(&["two-uris"]))),
        Err(X509Error::NotASuccessor)
    );
    // Decision mimid-1wgh.192: no change of type either way.
    let identity = b"mimi://a.example/u/alice";
    assert_eq!(
        check_successor((basic, identity), (x509, &alice)),
        Err(X509Error::NotASuccessor)
    );
    assert_eq!(
        check_successor((x509, &alice), (basic, identity)),
        Err(X509Error::NotASuccessor)
    );
    assert_eq!(check_successor((basic, identity), (basic, b"x")), Ok(()));
}

#[test]
fn an_intermediate_key_usage_must_allow_certificate_signing_when_present() {
    let trust = TrustStore::new(&[fixture("ku-root.der")], &[]).expect("trust");
    // The end entity also carries a KeyUsage without keyCertSign; the
    // RFC 5280 §6.1.4(n) rule is for the intermediate CA, not the leaf.
    let no_ku = X509Credential::new(vec![
        fixture("ku-leaf-no-ku.der"),
        fixture("ku-int-no-ku.der"),
    ])
    .expect("decode");
    assert_eq!(no_ku.validate(&trust, NOW), Ok(()));
    let no_cert_sign = X509Credential::new(vec![
        fixture("ku-leaf-no-cert-sign.der"),
        fixture("ku-int-no-cert-sign.der"),
    ])
    .expect("decode");
    assert!(
        matches!(
            no_cert_sign.validate(&trust, NOW),
            Err(ChainProblem::UntrustedPolicy(reason))
                if reason.contains("keyCertSign missing at chain index 1")
        ),
        "{:?}",
        no_cert_sign.validate(&trust, NOW)
    );
    // A malformed KeyPurposeId is rejected, not accepted as "no EKU".
    let bad_eku = X509Credential::new(vec![
        fixture("ku-leaf-bad-eku.der"),
        fixture("ku-int-no-ku.der"),
    ])
    .expect("decode");
    assert!(matches!(
        bad_eku.validate(&trust, NOW),
        Err(ChainProblem::Untrusted { .. } | ChainProblem::UntrustedPolicy(_))
    ));
}

#[test]
fn trust_stores_are_read_from_pem_text() {
    let ders = TrustStore::pem_certificates(&fixture("ec-root.pem")).expect("pem");
    assert_eq!(ders, [fixture("ec-root.der")]);
    let both = [fixture("ec-root.pem"), fixture("ec-int.pem")].concat();
    assert_eq!(
        TrustStore::pem_certificates(&both).expect("pem"),
        [fixture("ec-root.der"), fixture("ec-int.der")]
    );
    assert_eq!(
        TrustStore::pem_certificates(b"").expect("empty"),
        Vec::<Vec<u8>>::new()
    );
    assert!(
        TrustStore::pem_certificates(
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        )
        .is_err()
    );
    assert!(TrustStore::pem_certificates(b"\0\xff-----END CERTIFICATE-----").is_err());
    assert!(matches!(
        TrustStore::new(&[], &[]),
        Err(X509Error::TrustStore(_))
    ));
    assert!(matches!(
        TrustStore::new(&[vec![0x30, 0x00]], &[]),
        Err(X509Error::TrustStore(_))
    ));
}

#[test]
fn a_webpki_failure_is_the_source_of_an_untrusted_problem() {
    let trust = TrustStore::new(&[fixture("ku-root.der")], &[]).expect("trust");
    let credential = X509Credential::new(vec![
        fixture("ku-leaf-bad-eku.der"),
        fixture("ku-int-no-ku.der"),
    ])
    .expect("decode");
    let error = credential.validate(&trust, NOW).unwrap_err();
    assert!(matches!(error, ChainProblem::Untrusted { .. }), "{error:?}");
    let source = std::error::Error::source(&error).expect("webpki's error is kept");
    assert!(
        source.downcast_ref::<webpki::Error>().is_some(),
        "{source:?}"
    );
}
