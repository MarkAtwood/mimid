#!/usr/bin/env python3
"""Generates the X.509 MLS credential fixtures (RFC 9420 §5.3) for
crates/mimi-mls/tests/x509_*.rs and src/x509_tests.rs.

The certificates come from Python `cryptography`, not from the code under
test. Keys are fresh on every run, so a rerun changes every file; rerun it
only to replace the whole set, then update PROVENANCE (this script prints
its rows).

Run from this directory:  python3 -I generate.py

Files (DER unless named otherwise):

  ec-root.der, ec-root.pem    ECDSA P-256 self-signed root (the anchor)
  ec-int.der, ec-int.pem      ECDSA P-256 intermediate, signed by ec-root
  alice.der                   Ed25519 end entity, URI SAN
                              mimi://a.example/u/alice, signed by ec-int
  alice.ed25519               its Ed25519 private key, the raw 32-octet seed
  bob.der, bob.ed25519        the same for mimi://a.example/u/bob
  expired.der, expired.ed25519
                              mimi://a.example/u/carol, notAfter 2026-03-01
  two-uris.der, two-uris.ed25519
                              alice's user URI and an https URI, which is not
                              a user URI
  no-uri.der, no-uri.ed25519  a dNSName SAN only
  device-user.der, device-user.ed25519
                              a client URI mimi://a.example/d/SvPfLlwBQi-6oddVRrkqpw/04c7
                              and alice's user URI, the shape of the mocked-up
                              client certificate of draft-mahy-mimi-identity-05
                              §6.1
  device-only.der, device-only.ed25519
                              that client URI alone
  two-users.der, two-users.ed25519
                              alice's and bob's user URIs
  bidi-raw.der, bidi-raw.ed25519
                              a URI SAN whose IA5String holds the UTF-8 of
                              U+202E RIGHT-TO-LEFT OVERRIDE inside "alice",
                              which IA5String cannot carry (hand-built SAN)
  zwsp-pct.der, zwsp-pct.ed25519
                              a URI SAN mimi://a.example/u/ali%E2%80%8Bce,
                              U+200B ZERO WIDTH SPACE percent-encoded
  other-root.der, other-root.pem
                              a second P-256 root, never configured
  untrusted.der, untrusted.ed25519
                              alice's URI, signed directly by other-root
  deep-int1.der .. deep-int5.der
                              a chain of five intermediates under ec-root
  deep-leaf.der, deep-leaf.ed25519
                              mimi://a.example/u/dave under deep-int5: a
                              path of six certificates below the anchor
  alice-noncanonical.der      alice.der with the outer SEQUENCE length
                              re-encoded in one more octet than DER allows
  rsa-root.der                RSA-4096 self-signed root, the size a
                              long-lived enterprise or government root has
  rsa-int.der                 RSA-2048 intermediate with AIA, CRL
                              distribution point and certificate policies
  rsa-leaf.der, rsa-leaf.ed25519
                              Ed25519 end entity under rsa-int with the
                              usual enterprise extensions: SAN (URI and
                              rfc822Name), key usage, extended key usage,
                              AIA, CRL distribution point, policies,
                              subject and authority key identifiers. This
                              chain is the one bead mimid-7yn7.4.1.1 sized.

Validity: roots and intermediates 2025-01-01 to 2045-01-01 (rsa-int to
2035-01-01), end entities 2026-01-01 to 2027-12-31 except expired.der.
Tests pass "now" explicitly, so the dates never go stale.
"""

import datetime
import hashlib
import sys

import cryptography
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID

UTC = datetime.timezone.utc
CA_FROM = datetime.datetime(2025, 1, 1, tzinfo=UTC)
CA_TO = datetime.datetime(2045, 1, 1, tzinfo=UTC)
EE_FROM = datetime.datetime(2026, 1, 1, tzinfo=UTC)
EE_TO = datetime.datetime(2027, 12, 31, tzinfo=UTC)

written = []


def write(name, data):
    with open(name, "wb") as f:
        f.write(data)
    written.append((hashlib.sha256(data).hexdigest(), name))


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def name(cn, org="mimid test PKI"):
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


serial = [1000]


def next_serial():
    serial[0] += 1
    return serial[0]


def ca_cert(subject, key, issuer, issuer_key, path_len, extra=(), not_after=CA_TO):
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(next_serial())
        .not_valid_before(CA_FROM)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_len), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    for ext in extra:
        builder = builder.add_extension(ext, critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def end_entity(
    cn,
    issuer_cert,
    issuer_key,
    san=None,
    raw_san=None,
    not_after=EE_TO,
    extra=(),
):
    key = ed25519.Ed25519PrivateKey.generate()
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(cn))
        .issuer_name(issuer_cert.subject)
        .public_key(key.public_key())
        .serial_number(next_serial())
        .not_valid_before(EE_FROM)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    if san is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
    if raw_san is not None:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(ExtensionOID.SUBJECT_ALTERNATIVE_NAME, raw_san),
            critical=False,
        )
    for ext, critical in extra:
        builder = builder.add_extension(ext, critical=critical)
    cert = builder.sign(issuer_key, hashes.SHA256())
    seed = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    return cert, seed


def leaf(file, cn, issuer_cert, issuer_key, **kw):
    cert, seed = end_entity(cn, issuer_cert, issuer_key, **kw)
    write(file + ".der", der(cert))
    write(file + ".ed25519", seed)
    return cert


def uri(u):
    return [x509.UniformResourceIdentifier(u)]


def main():
    # The anchor and intermediate the tests configure.
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = ca_cert(name("mimid test root"), root_key, name("mimid test root"), root_key, None)
    int_key = ec.generate_private_key(ec.SECP256R1())
    inter = ca_cert(name("mimid test intermediate"), int_key, root.subject, root_key, 0)
    write("ec-root.der", der(root))
    write("ec-root.pem", pem(root))
    write("ec-int.der", der(inter))
    write("ec-int.pem", pem(inter))

    leaf("alice", "alice", inter, int_key, san=uri("mimi://a.example/u/alice"))
    leaf("bob", "bob", inter, int_key, san=uri("mimi://a.example/u/bob"))
    leaf(
        "expired",
        "carol",
        inter,
        int_key,
        san=uri("mimi://a.example/u/carol"),
        not_after=datetime.datetime(2026, 3, 1, tzinfo=UTC),
    )
    leaf(
        "two-uris",
        "alice",
        inter,
        int_key,
        san=uri("mimi://a.example/u/alice") + uri("https://a.example/alice"),
    )
    leaf("no-uri", "alice", inter, int_key, san=[x509.DNSName("a.example")])
    device = "mimi://a.example/d/SvPfLlwBQi-6oddVRrkqpw/04c7"
    leaf(
        "device-user",
        "alice",
        inter,
        int_key,
        san=uri(device) + uri("mimi://a.example/u/alice"),
    )
    leaf("device-only", "alice", inter, int_key, san=uri(device))
    leaf(
        "two-users",
        "alice",
        inter,
        int_key,
        san=uri("mimi://a.example/u/alice") + uri("mimi://a.example/u/bob"),
    )

    # GeneralNames ::= SEQUENCE { uniformResourceIdentifier [6] IA5String }
    # built by hand, since IA5String cannot hold U+202E and cryptography
    # refuses to encode it.
    value = "mimi://a.example/u/ali\u202ece".encode("utf-8")
    assert len(value) < 128
    general_name = bytes([0x86, len(value)]) + value
    raw_san = bytes([0x30, len(general_name)]) + general_name
    leaf("bidi-raw", "alice", inter, int_key, raw_san=raw_san)
    leaf("zwsp-pct", "alice", inter, int_key, san=uri("mimi://a.example/u/ali%E2%80%8Bce"))

    # A root nobody configures.
    other_key = ec.generate_private_key(ec.SECP256R1())
    other = ca_cert(name("other root"), other_key, name("other root"), other_key, None)
    write("other-root.der", der(other))
    write("other-root.pem", pem(other))
    leaf("untrusted", "alice", other, other_key, san=uri("mimi://a.example/u/alice"))

    # Five intermediates deep.
    parent, parent_key = root, root_key
    for i in range(1, 6):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = ca_cert(name(f"deep intermediate {i}"), key, parent.subject, parent_key, None)
        write(f"deep-int{i}.der", der(cert))
        parent, parent_key = cert, key
    leaf("deep-leaf", "dave", parent, parent_key, san=uri("mimi://a.example/u/dave"))

    # alice.der with its outer length in one octet more than DER allows:
    # 30 82 LL LL ... becomes 30 83 00 LL LL ... (X.690 §10.1).
    with open("alice.der", "rb") as f:
        alice = f.read()
    assert alice[0] == 0x30 and alice[1] == 0x82, alice[:2].hex()
    write("alice-noncanonical.der", bytes([0x30, 0x83, 0x00]) + alice[2:])

    # The sizing chain: what an enterprise or government PKI issues.
    rsa_root_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    rsa_root = ca_cert(
        name("Example Government Root CA 2025", "Example Government PKI"),
        rsa_root_key,
        name("Example Government Root CA 2025", "Example Government PKI"),
        rsa_root_key,
        None,
    )
    aia = x509.AuthorityInformationAccess(
        [
            x509.AccessDescription(
                x509.oid.AuthorityInformationAccessOID.CA_ISSUERS,
                x509.UniformResourceIdentifier("http://pki.example.gov/certs/root-2025.crt"),
            ),
            x509.AccessDescription(
                x509.oid.AuthorityInformationAccessOID.OCSP,
                x509.UniformResourceIdentifier("http://ocsp.pki.example.gov"),
            ),
        ]
    )
    crldp = x509.CRLDistributionPoints(
        [
            x509.DistributionPoint(
                full_name=[x509.UniformResourceIdentifier("http://pki.example.gov/crl/root-2025.crl")],
                relative_name=None,
                reasons=None,
                crl_issuer=None,
            )
        ]
    )
    policies = x509.CertificatePolicies(
        [
            x509.PolicyInformation(
                x509.ObjectIdentifier("2.16.840.1.101.3.2.1.3.13"),
                ["https://pki.example.gov/cps"],
            )
        ]
    )
    rsa_int_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_int = ca_cert(
        name("Example Government Messaging CA 1", "Example Government PKI"),
        rsa_int_key,
        rsa_root.subject,
        rsa_root_key,
        0,
        extra=(
            aia,
            crldp,
            policies,
            x509.AuthorityKeyIdentifier.from_issuer_public_key(rsa_root_key.public_key()),
        ),
        not_after=datetime.datetime(2035, 1, 1, tzinfo=UTC),
    )
    write("rsa-root.der", der(rsa_root))
    write("rsa-int.der", der(rsa_int))
    leaf(
        "rsa-leaf",
        "Alice Example",
        rsa_int,
        rsa_int_key,
        san=uri("mimi://a.example/u/alice") + [x509.RFC822Name("alice@a.example")],
        extra=(
            (
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                True,
            ),
            (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False),
            (aia, False),
            (crldp, False),
            (policies, False),
            (x509.AuthorityKeyIdentifier.from_issuer_public_key(rsa_int_key.public_key()), False),
        ),
    )

    print(f"# generated with cryptography {cryptography.__version__}, Python {sys.version.split()[0]}")
    for digest, file in written:
        print(f"{digest}  {file}")


if __name__ == "__main__":
    main()
