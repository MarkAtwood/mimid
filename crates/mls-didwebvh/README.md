# mls-didwebvh

draft-atwood-mls-didwebvh-credential-01: the `did_webvh` MLS credential,
its did:webvh log verification, the `did_webvh_heads` record, the
controller side, and the group rules over abstract leaves, for
[mimid](https://github.com/MarkAtwood/mimid).

It does no I/O and does not depend on an MLS library: a caller supplies
the bytes, and applying the rules to an OpenMLS group is `mimi-mls`'s
job.

Part of a Rust reference implementation of IETF MIMI over MLS
(RFC 9420), which implements the drafts as written. It is built to
implement and prove those drafts, not hardened for production use.

The crate's rustdoc has a `# Limitations` section saying what it does
not do.

## Licence

Apache-2.0: see `LICENSE` and `NOTICE`.
