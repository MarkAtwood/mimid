#!/usr/bin/env python3
"""Generates draft-example.cbor from the structure of
 draft-mahy-mimi-av-metadata-02 §4, and the commented hex beside it.

The bytes are written directly from the draft's CDDL and RFC 8949's head
encoding, not by mimid. Run with python3; no packages are needed.
"""
from pathlib import Path

HERE = Path(__file__).resolve().parent
lines = []


def head(major, arg):
    if arg < 24:
        return bytes([(major << 5) | arg])
    if arg <= 0xFF:
        return bytes([(major << 5) | 24, arg])
    if arg <= 0xFFFF:
        return bytes([(major << 5) | 25]) + arg.to_bytes(2, "big")
    if arg <= 0xFFFFFFFF:
        return bytes([(major << 5) | 26]) + arg.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + arg.to_bytes(8, "big")


def emit(data, comment):
    lines.append((data.hex(), comment))


def raw(data, comment):
    emit(data, comment)


def uint(value, comment):
    emit(head(0, value), f"{comment}: {value}")


def text(value, comment):
    encoded = value.encode()
    emit(head(3, len(encoded)) + encoded, f"{comment}: {value!r}")


def bstr(value, comment):
    emit(head(2, len(value)) + value, f"{comment}: {len(value)} octets")


def array(count, comment):
    emit(head(4, count), f"{comment}: array({count})")


def map_(count, comment):
    emit(head(5, count), f"{comment}: map({count})")


ALT = "two golden retriever puppies playing in overgrown grass lit with low sunlight"

array(7, "mimiContent")
bstr(bytes(16), "salt, all zero")
raw(b"\xf6", "replaces: null")
bstr(b"", "topicId: empty")
raw(b"\xf6", "expires: null")
raw(b"\xf6", "inReplyTo: null")
map_(1, "mimiExtensions")
uint(6, "extension key 6 (av-metadata)")
array(3, "av_metadata")


def field_uint(key, value, label):
    uint(key, label)
    uint(value, label)


# Entry 1: video at part 2, preview at part 4.
map_(7, "metadata_entry: video")
field_uint(1, 2, "part_index")
field_uint(2, 3, "type: video")
field_uint(3, 1920, "width")
field_uint(4, 1080, "height")
field_uint(5, 37000, "duration (ms)")
field_uint(6, 4, "preview_index")
uint(7, "accessibility_text")
text(ALT, "accessibility_text")
# Entry 2: preview image at part 4.
map_(4, "metadata_entry: image")
field_uint(1, 4, "part_index")
field_uint(2, 2, "type: image")
field_uint(3, 1920, "width")
field_uint(4, 1080, "height")
# Entry 3: audio at part 7.
map_(4, "metadata_entry: audio")
field_uint(1, 7, "part_index")
field_uint(2, 1, "type: audio")
field_uint(5, 9450, "duration (ms)")
uint(7, "accessibility_text")
text("uproarious laughter", "accessibility_text")
# Body: processAll root at index 0, children 1..=7 in order.
array(5, "body: NestedPart")
uint(1, "disposition: render")
text("", "language: empty")
uint(3, "cardinality: multi")
uint(2, "partSemantics: processAll")
array(7, "parts")
single_ct = "text/plain;charset=utf-8"
for index, label, content in [
    (1, "part 1", b"puppies"),
    (3, "part 3", b"preview follows"),
    (5, "part 5", b"audio follows"),
    (6, "part 6", b"laugh"),
]:
    array(5, f"part {index}: NestedPart SinglePart {label}")
    uint(1, "disposition: render")
    text("", "language: empty")
    uint(1, "cardinality: single")
    text(single_ct, "contentType")
    bstr(content, "content")
    if index == 1:
        array(15, "part 2: NestedPart ExternalPart video")
        uint(6, "disposition: attachment")
        text("", "language: empty")
        uint(2, "cardinality: external")
        text("video/mp4", "contentType")
        text("https://example.com/puppies.mp4", "url")
        uint(0, "expires")
        uint(12345, "size")
        uint(0, "encAlg: none")
        bstr(b"", "key")
        bstr(b"", "nonce")
        bstr(b"", "aad")
        uint(0, "hashAlg: none")
        bstr(b"", "contentHash")
        text("", "description: empty")
        text("puppies.mp4", "filename")
    if index == 3:
        array(15, "part 4: NestedPart ExternalPart image preview")
        uint(8, "disposition: preview")
        text("", "language: empty")
        uint(2, "cardinality: external")
        text("image/jpeg", "contentType")
        text("https://example.com/preview.jpg", "url")
        uint(0, "expires")
        uint(4567, "size")
        uint(0, "encAlg: none")
        bstr(b"", "key")
        bstr(b"", "nonce")
        bstr(b"", "aad")
        uint(0, "hashAlg: none")
        bstr(b"", "contentHash")
        text("", "description: empty")
        text("preview.jpg", "filename")
    if index == 6:
        array(15, "part 7: NestedPart ExternalPart audio")
        uint(6, "disposition: attachment")
        text("", "language: empty")
        uint(2, "cardinality: external")
        text("audio/mpeg", "contentType")
        text("https://example.com/laugh.mp3", "url")
        uint(0, "expires")
        uint(2345, "size")
        uint(0, "encAlg: none")
        bstr(b"", "key")
        bstr(b"", "nonce")
        bstr(b"", "aad")
        uint(0, "hashAlg: none")
        bstr(b"", "contentHash")
        text("", "description: empty")
        text("laugh.mp3", "filename")

data = b"".join(bytes.fromhex(hex_) for hex_, _ in lines)
(HERE / "draft-example.cbor").write_bytes(data)
with (HERE / "draft-example.hex").open("w") as f:
    f.write("# draft-mahy-mimi-av-metadata-02 §4 example, as one mimiContent.\n")
    f.write("# Hex pairs then a comment; generated by generate.py.\n")
    for hex_, comment in lines:
        f.write(f"{hex_:<24} # {comment}\n")
print(f"wrote {len(data)} octets")