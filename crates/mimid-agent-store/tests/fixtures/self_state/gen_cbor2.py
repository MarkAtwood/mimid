#!/usr/bin/env python3
"""Independent encoding of the self-state fixtures with Python cbor2.

Builds each fixture's value from the CBOR diagnostic notation at the top of
its hand-written .hex file (docs/design/self-room.md §6.2) and writes
cbor2.dumps(value, canonical=True), RFC 8949 §4.2.1 core deterministic
encoding, to <name>.cbor beside it. Nothing here uses mimid's code.

tests/self_state_codec.rs requires each .cbor file to equal its .hex
file's bytes, to decode to the expected value, and to re-encode to the
same bytes.

Usage: python3 -I gen_cbor2.py   (with cbor2 installed; here cbor2 6.3.0
in a venv outside the repository). Writes into this script's directory.
"""

import pathlib

import cbor2

HERE = pathlib.Path(__file__).resolve().parent

BOB = "mimi://a.example/u/bob"
EVE = "mimi://a.example/u/eve"
TEAM = "mimi://a.example/r/team"


def message_id(octet):
    """A MessageId: hash algorithm 1, then 31 copies of `octet`."""
    return bytes([1]) + bytes([octet]) * 31


FIXTURES = {
    "ops-block": [1, [0, [[0, BOB, True]]]],
    "ops-contact": [1, [0, [[1, BOB, True, "Bob"], [1, EVE, False, None]]]],
    "ops-read": [
        1,
        [0, [[2, TEAM, 1764806400123, message_id(0xAA), 1764806405000]]],
    ],
    "ops-unknown": [
        1,
        [
            0,
            [
                [0, BOB, False],
                [7, {"a": 1, "b": [b"\x00\xff", -2]}, 1.5, None],
            ],
        ],
    ],
    "snapshot": [
        1,
        [
            1,
            [
                [1764806300000, message_id(0x11), [0, BOB, True]],
                [
                    1764806301000,
                    message_id(0x22),
                    [1, BOB, True, "Al\u200bice\u202e"],
                ],
                [
                    1764806405000,
                    message_id(0x33),
                    [2, TEAM, 1764806400123, message_id(0xAA), 1764806405000],
                ],
                [1764806405000, message_id(0x44), [9, "x"]],
            ],
        ],
    ],
    # Decision mimid-1wgh.350: ops and a snapshot entry with a base.
    "ops-base": [
        1,
        [
            0,
            [
                [0, BOB, False, [1764806405000, message_id(0x55)]],
                [1, EVE, True, "Eve", None],
            ],
        ],
    ],
    "snapshot-base": [
        1,
        [
            1,
            [
                [
                    1764806500000,
                    message_id(0x66),
                    [0, BOB, True, [1764806405000, message_id(0x55)]],
                ],
            ],
        ],
    ],
    "snapshot-watermark": [
        1,
        [
            1,
            [[1764806405000, message_id(0x33), [1, EVE, False, None]]],
            [1764806301000, message_id(0x22)],
        ],
    ],
}


def main():
    for name, value in FIXTURES.items():
        (HERE / f"{name}.cbor").write_bytes(cbor2.dumps(value, canonical=True))
        print(f"wrote {name}.cbor")


if __name__ == "__main__":
    main()
