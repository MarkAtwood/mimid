# mimi-content

draft-ietf-mimi-content-10: the MIMI message format's CBOR codec and
`MessageId`, for [mimid](https://github.com/MarkAtwood/mimid).

A spec crate: synchronous, pure, and free of any MLS library. Attachment
encryption is §14 of the draft and is not here.

Part of a Rust reference implementation of IETF MIMI over MLS
(RFC 9420), which implements the drafts as written. It is built to
implement and prove those drafts, not hardened for production use.

The crate's rustdoc has a `# Limitations` section saying what it does
not do.

## Licence

Apache-2.0: see `LICENSE` and `NOTICE`.
