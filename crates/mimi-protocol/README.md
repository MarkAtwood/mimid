# mimi-protocol

draft-ietf-mimi-protocol-07: the MIMI wire types and franking, with
`components`, the mls-extensions-11 §4.7 application logic for the room
components a hub and its agents share, for
[mimid](https://github.com/MarkAtwood/mimid).

A spec crate: synchronous, pure, and with no direct use of an MLS
library. MLS structures reach it through `mimi_mls::wire`.

Part of a Rust reference implementation of IETF MIMI over MLS
(RFC 9420), which implements the drafts as written. It is built to
implement and prove those drafts, not hardened for production use.

The crate's rustdoc has a `# Limitations` section saying what it does
not do.

## Licence

Apache-2.0: see `LICENSE` and `NOTICE`.
