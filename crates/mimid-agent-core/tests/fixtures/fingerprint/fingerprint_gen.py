#!/usr/bin/env python3
"""Oracle for mimid-agent-core's `fingerprint` module (bead mimid-7n7n.10.2).

Written from the text of libsignal's rust/protocol/src/fingerprint.rs
(commit b248c7c0, `get_fingerprint` and `get_encoded_string`) and of
docs/design/identity-trust.md section 3; it never calls or reads mimid's
Rust code. Standard library only, except pyca/cryptography to derive the
two signature public keys from their published private keys.

It first reproduces libsignal's version-1 test vector (the displayable
60 digits and the first 32 octets of each side's hash, which the
scannable fingerprints carry) and exits non-zero on any difference;
only then does it print the mimid vectors (decision mimid-1wgh.206):

  version 0x6D01: the per-user half over a did:webvh SCID (46 ASCII
                  octets) and a normalized user URI; the 60-digit code
  version 0x6D02: the device fingerprint over the TLS-encoded
                  SignaturePublicKey (RFC 9420 section 2.1.2 length
                  prefix) and a normalized user URI
  clientId:       base32 lowercase, unpadded, of the first 16 octets of
                  SHA-256("mimid client" || 0x00 || key octets)

Usage (from this directory):
  python3 -I fingerprint_gen.py SCID_LOG_A SCID_LOG_B > fingerprint_gen.out
where each argument is a did.jsonl from the DIF did:webvh test suite
(see PROVENANCE); the SCID is read from its first entry.
"""

import base64
import hashlib
import json
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

ITERATIONS = 5200  # libsignal fingerprint.rs test, "5200 > 112 bits"


def signal_hash(version: bytes, key: bytes, ident: bytes) -> bytes:
    """libsignal Fingerprint::get_fingerprint: iteration 0 hashes
    version || key || id || key; each later one hashes previous || key."""
    assert len(version) == 2
    h = hashlib.sha512(version + key + ident + key).digest()
    for _ in range(1, ITERATIONS):
        h = hashlib.sha512(h + key).digest()
    return h


def encoded_string(h: bytes) -> str:
    """libsignal get_encoded_string: six 5-octet big-endian chunks, each
    mod 100000, as five decimal digits."""
    return "".join(
        "%05d" % (int.from_bytes(h[5 * i : 5 * i + 5], "big") % 100000)
        for i in range(6)
    )


def displayable(a: str, b: str) -> str:
    """libsignal DisplayableFingerprint: the lesser half first."""
    return a + b if a < b else b + a


def varint(n: int) -> bytes:
    """RFC 9420 section 2.1.2 variable-size length, minimal encoding."""
    if n < 1 << 6:
        return bytes([n])
    if n < 1 << 14:
        return (0x4000 | n).to_bytes(2, "big")
    if n < 1 << 30:
        return (0x80000000 | n).to_bytes(4, "big")
    raise ValueError(n)


def fail(msg: str) -> None:
    print("SELF-CHECK FAILED: " + msg, file=sys.stderr)
    sys.exit(1)


# --- 1. libsignal's version-1 vector (fingerprint.rs fingerprint_test_v1) ---

ALICE_IDENTITY = bytes.fromhex(
    "0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868"
)
BOB_IDENTITY = bytes.fromhex(
    "05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b"
)
ALICE_STABLE_ID = b"+14152222222"
BOB_STABLE_ID = b"+14153333333"
DISPLAYABLE_FINGERPRINT_V1 = (
    "300354477692869396892869876765458257569162576843440918079131"
)
# ALICE_SCANNABLE_FINGERPRINT_V1 is protobuf: 0801 (version 1), then
# 12 22 0a 20 <local 32 octets>, then 1a 22 0a 20 <remote 32 octets>.
ALICE_SCANNABLE_FINGERPRINT_V1 = bytes.fromhex(
    "080112220a201e301a0353dce3dbe7684cb8336e85136cdc0ee96219494ada305d62a7bd61df"
    "1a220a20d62cbf73a11592015b6b9f1682ac306fea3aaf3885b84d12bca631e9d4fb3a4d"
)

signal_version = b"\x00\x00"  # fingerprint.rs: fingerprint_version = 0x0000
alice_hash = signal_hash(signal_version, ALICE_IDENTITY, ALICE_STABLE_ID)
bob_hash = signal_hash(signal_version, BOB_IDENTITY, BOB_STABLE_ID)
if ALICE_SCANNABLE_FINGERPRINT_V1[6:38] != alice_hash[:32]:
    fail("Alice's hash prefix")
if ALICE_SCANNABLE_FINGERPRINT_V1[42:74] != bob_hash[:32]:
    fail("Bob's hash prefix")
alice_half = encoded_string(alice_hash)
bob_half = encoded_string(bob_hash)
if displayable(alice_half, bob_half) != DISPLAYABLE_FINGERPRINT_V1:
    fail("displayable v1")
if displayable(bob_half, alice_half) != DISPLAYABLE_FINGERPRINT_V1:
    fail("displayable v1, Bob's side")

# RFC 9420 section 2.1.2's examples, decoded back from our encoder.
for value, encoded in ((494878333, "9d7f3e7d"), (15293, "7bbd"), (37, "25")):
    if varint(value).hex() != encoded:
        fail("varint %d" % value)

# --- 2. inputs for the mimid vectors ---

def scid_of(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        entry = json.loads(f.readline())
    scid = entry["parameters"]["scid"]
    if len(scid) != 46 or not scid.isascii():
        fail("SCID shape in " + path)
    return scid


SCID_A = scid_of(sys.argv[1])
SCID_B = scid_of(sys.argv[2])
URI_A = "mimi://a.example/u/alice"
URI_B = "mimi://b.example/u/bob"
URI_UTF8 = "mimi://a.example/u/zoë"  # literal U+00EB, sent as UTF-8

# RFC 8032 section 7.1 TEST 1.
ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(
    bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
)
ED25519_KEY = ed_priv.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)
if ED25519_KEY.hex() != "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a":
    fail("RFC 8032 TEST 1 public key")

# RFC 6979 appendix A.2.5 (P-256) private key x; the public key is the
# SEC1 uncompressed point, as RFC 9420 section 5.1.1 sends it.
p256_priv = ec.derive_private_key(
    int("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", 16),
    ec.SECP256R1(),
)
P256_KEY = p256_priv.public_key().public_bytes(
    serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
)
if P256_KEY.hex() != (
    "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
):
    fail("RFC 6979 A.2.5 public key")

V_USER = b"\x6d\x01"
V_DEVICE = b"\x6d\x02"


def user_half(scid: str, uri: str) -> str:
    return encoded_string(signal_hash(V_USER, scid.encode("ascii"), uri.encode("utf-8")))


def device_half(key: bytes, uri: str) -> str:
    return encoded_string(signal_hash(V_DEVICE, varint(len(key)) + key, uri.encode("utf-8")))


def client_id(key: bytes) -> str:
    digest = hashlib.sha256(b"mimid client\x00" + key).digest()[:16]
    return base64.b32encode(digest).decode("ascii").rstrip("=").lower()


# --- 3. output: "name value", one per line ---

def out(name: str, value: str) -> None:
    print(name, value)


out("libsignal_v1_alice_half", alice_half)
out("libsignal_v1_bob_half", bob_half)
out("libsignal_v1_code", DISPLAYABLE_FINGERPRINT_V1)
out("scid_a", SCID_A)
out("scid_b", SCID_B)
out("uri_a", URI_A)
out("uri_b", URI_B)
out("uri_utf8_hex", URI_UTF8.encode("utf-8").hex())
ha = user_half(SCID_A, URI_A)
hb = user_half(SCID_B, URI_B)
out("user_half_a", ha)
out("user_half_b", hb)
out("comparison_code", displayable(ha, hb))
out("user_half_a_utf8", user_half(SCID_A, URI_UTF8))
out("ed25519_key", ED25519_KEY.hex())
out("p256_key", P256_KEY.hex())
out("device_ed25519_a", device_half(ED25519_KEY, URI_A))
out("device_p256_b", device_half(P256_KEY, URI_B))
out("client_id_ed25519", client_id(ED25519_KEY))
out("client_id_p256", client_id(P256_KEY))
