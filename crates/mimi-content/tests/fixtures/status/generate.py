#!/usr/bin/env python3
"""Write draft-02-example.cbor from the §5 example of
draft-mahy-mimi-message-status-02, byte by byte as the draft's CBOR
pretty-printed hexadecimal gives it.

Run: python3 generate.py
"""

# 84: array(4), MessageStatusReport
#   82: array(2), PerMessageStatus
#     58 20: bytes(32), messageId
#       01 7c e5 48 37 40 4c 36 96 e0 c7 47 b9 85 cb 17
#       27 16 d0 ed 0a 3d 24 9c a6 3a ce 7d 82 a0 96 f4
#     02: unsigned(2), read
#   82 58 20:
#       01 53 54 97 3c 2b 65 ca 93 7b f1 e0 35 ae 53 a5
#       ab 80 e9 47 af a4 3d 46 92 0d 42 02 e5 cc 0b 27
#     02: read
#   82 58 20:
#       01 8d 82 5a df 9f 6b e0 0d ca fc 57 04 c4 10 2f
#       50 22 e7 42 19 d0 b6 03 e4 \xba 76 22 65 40 42 af
#     00: unread
#   82 58 20:
#       01 e5 9d b8 17 39 39 fa cc 2c 8a 4a 0f 0a e8 d0
#       c7 a1 1a 81 23 96 26 63 0c 94 64 a8 d6 71 7a 03
#     03: expired
DATA = bytes.fromhex(
    ""
    "84"
    "82 58 20"
    "017ce54837404c3696e0c747b985cb17"
    "2716d0ed0a3d249ca63ace7d82a096f4"
    "02"
    "82 58 20"
    "015354973c2b65ca937bf1e035ae53a5"
    "ab80e947afa43d46920d4202e5cc0b27"
    "02"
    "82 58 20"
    "018d825adf9f6be00dcafc5704c4102f"
    "5022e74219d0b603e4ba7622654042af"
    "00"
    "82 58 20"
    "01e59db8173939facc2c8a4a0f0ae8d0"
    "c7a11a81239626630c9464a8d6717a03"
    "03"
)

if __name__ == "__main__":
    with open("draft-02-example.cbor", "wb") as f:
        f.write(DATA)
    print(f"wrote draft-02-example.cbor ({len(DATA)} bytes)")