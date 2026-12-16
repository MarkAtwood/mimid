#!/usr/bin/env python3
"""Generates the KeyUsage fixtures for x509_credential.rs.

Run from this directory:  python3 -I generate_key_usage.py

These are the RFC 5280 §6.1.4(n) cases MIMI checks after webpki:

  ku-root.der                  ECDSA P-256 self-signed root
  ku-int-no-cert-sign.der     CA with KeyUsage present but without
                              keyCertSign (digitalSignature only)
  ku-int-no-ku.der            CA with no KeyUsage extension
  ku-leaf-no-cert-sign.der    Ed25519 end entity, URI SAN
                              mimi://a.example/u/alice, under the first
  ku-leaf-no-ku.der           the same under the second
  *.ed25519                   the end entities' raw Ed25519 seeds

Both end entities carry a KeyUsage extension without keyCertSign too, so
the tests show that MIMI does not apply the CA rule to the end entity.
Validity matches generate.py's: CAs 2025-01-01 to 2045-01-01, end
entities 2026-01-01 to 2027-12-31, so the fixed test clocks apply.
"""

import datetime
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtensionOID, NameOID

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


def name(cn):
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "mimid test PKI"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def key_usage(key_cert_sign):
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=key_cert_sign,
        crl_sign=key_cert_sign,
        encipher_only=False,
        decipher_only=False,
    )


serial = [2000]


def next_serial():
    serial[0] += 1
    return serial[0]


def ca_cert(subject, key, issuer, issuer_key, key_usage_extension):
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(next_serial())
        .not_valid_before(CA_FROM)
        .not_valid_after(CA_TO)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
    )
    if key_usage_extension is not None:
        builder = builder.add_extension(key_usage_extension, critical=True)
    return builder.sign(issuer_key, hashes.SHA256())


def end_entity(issuer_cert, issuer_key, bad_eku=False):
    key = ed25519.Ed25519PrivateKey.generate()
    builder = (
        x509.CertificateBuilder()
        .subject_name(name("key usage leaf"))
        .issuer_name(issuer_cert.subject)
        .public_key(key.public_key())
        .serial_number(next_serial())
        .not_valid_before(EE_FROM)
        .not_valid_after(EE_TO)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(key_usage(False), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier("mimi://a.example/u/alice")]
            ),
            critical=False,
        )
    )
    if bad_eku:
        # EXTENDED_KEY_USAGE containing an INTEGER where a KeyPurposeId
        # OID must be: malformed, so path validation must fail closed.
        builder = builder.add_extension(
            x509.UnrecognizedExtension(
                ExtensionOID.EXTENDED_KEY_USAGE, b"\x30\x03\x02\x01\x01"
            ),
            critical=False,
        )
    cert = builder.sign(issuer_key, hashes.SHA256())
    seed = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    return cert, seed


root_key = ec.generate_private_key(ec.SECP256R1())
root = ca_cert(name("key usage root"), root_key, name("key usage root"), root_key, key_usage(True))
write("ku-root.der", der(root))

no_cert_sign_key = ec.generate_private_key(ec.SECP256R1())
no_cert_sign = ca_cert(
    name("key usage intermediate without keyCertSign"),
    no_cert_sign_key,
    root.subject,
    root_key,
    key_usage(False),
)
write("ku-int-no-cert-sign.der", der(no_cert_sign))

no_ku_key = ec.generate_private_key(ec.SECP256R1())
no_ku = ca_cert(
    name("key usage intermediate without KeyUsage"),
    no_ku_key,
    root.subject,
    root_key,
    None,
)
write("ku-int-no-ku.der", der(no_ku))

for stem, issuer, issuer_key in [
    ("ku-leaf-no-cert-sign", no_cert_sign, no_cert_sign_key),
    ("ku-leaf-no-ku", no_ku, no_ku_key),
]:
    cert, seed = end_entity(issuer, issuer_key)
    write(stem + ".der", der(cert))
    write(stem + ".ed25519", seed)

bad_eku, seed = end_entity(no_ku, no_ku_key, bad_eku=True)
write("ku-leaf-bad-eku.der", der(bad_eku))
write("ku-leaf-bad-eku.ed25519", seed)

for digest, filename in written:
    print(f"{digest}  {filename}")