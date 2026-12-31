# mimid-admin

The hub-admin command parser, the typed `/local/v1` request and response
JSON with its strict codec, the async `AdminApi` trait, the no-proxy
loopback HTTP client and the command handlers, shared by mimid's server
and its agent.

One home for command parsing, endpoint paths, bearer authentication and
command handling, so the two programs cannot drift. A handler's output
carries a flag marking the answers that must not be stored or logged:
an issued token, a private provider key, and a key-material dump.

Part of [mimid](https://github.com/MarkAtwood/mimid), a Rust reference
implementation of IETF MIMI over MLS (RFC 9420), which implements the
drafts as written. It is built to implement and prove those drafts, not
hardened for production use.

The crate's rustdoc has a `# Limitations` section saying what it does
not do.

## Licence

Apache-2.0: see `LICENSE` and `NOTICE`.
