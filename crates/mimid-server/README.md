# mimid-server

The MIMI provider: the hub and follower roles, the live stream users'
agents reach it over, the asset server and the admin CLI.

Part of [mimid](https://github.com/MarkAtwood/mimid), a Rust reference
implementation of IETF MIMI over MLS (RFC 9420), which implements the
drafts as written. It is built to implement and prove those drafts, not
hardened for production use.

A hub never parses or decrypts application ciphertext: it routes
franked, encrypted messages and applies room policy to the Commits it
accepts.

The crate's rustdoc has a `# Limitations` section saying what it does
not do.

## Licence

Apache-2.0: see `LICENSE` and `NOTICE`.
