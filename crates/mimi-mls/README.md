# mimi-mls

The MLS layer of [mimid](https://github.com/MarkAtwood/mimid): all of
mimid's OpenMLS use, the `wire` newtypes that carry an RFC 9420
structure as the bytes it arrived in, the MLS label helpers, and the
`Store` whose SQLite connection a caller shares for its own tables and
transactions.

Every other mimid crate reaches MLS through this one. It does no I/O.

Part of a Rust reference implementation of IETF MIMI over MLS
(RFC 9420), which implements the drafts as written. It is built to
implement and prove those drafts, not hardened for production use.

Each module's rustdoc has a `# Limitations` section saying what it does
not do.

## Licence

Apache-2.0: see `LICENSE` and `NOTICE`.
