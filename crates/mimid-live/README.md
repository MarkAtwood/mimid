# mimid-live

The messages and strict CBOR codec of mimid's live stream, the one
protocol between an agent and its provider, with the keepalive pair its
hello negotiates (draft-atwood-mimi-keepalive-00 §4.1 and §4.3).

Wire types only: it does no I/O, and the pacing probe belongs to the
caller.

Part of [mimid](https://github.com/MarkAtwood/mimid), a Rust reference
implementation of IETF MIMI over MLS (RFC 9420), which implements the
drafts as written. It is built to implement and prove those drafts, not
hardened for production use.

The crate's rustdoc has a `# Limitations` section saying what it does
not do.

## Licence

Apache-2.0: see `LICENSE` and `NOTICE`.
