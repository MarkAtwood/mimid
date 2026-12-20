/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The named limits of the mimid front-end protocol, versions 1 to 3
 * (docs/design/agent-frontend-protocol.md §4; decisions mimid-1wgh.266
 * and mimid-1wgh.272). Every value is INVENTED, NOT FROM SPEC.
 *
 * Each is the constant of the same name in the Rust crate mimid-frontend
 * (crates/mimid-frontend/src/lib.rs), kept in step by hand: the test
 * crate mimid-frontend-ctest compiles a program that prints every MFE_
 * constant below and requires each to equal the Rust one, and every Rust
 * one listed there to be printed (tests/limits.rs).
 */
#ifndef MIMIDFE_LIMITS_H
#define MIMIDFE_LIMITS_H

/* VERSION: the newest `v` of both hellos the decoders read: 2 added
 * CredentialActive (decision mimid-1wgh.382); 3 added the
 * consentRequested action outcome (decision mimid-1wgh.369). */
#define MFE_VERSION 3u

/* OLDEST_VERSION: the oldest `v` the decoders read, and the one
 * mfe_conn_hello says: the library sends no request of version 2 or 3,
 * so it speaks to an agent of any version. */
#define MFE_OLDEST_VERSION 1u

/* FRAME_PREFIX_LEN: the octets of a frame's big-endian length prefix. */
#define MFE_FRAME_PREFIX_LEN 4u

/* MAX_FRAME_LEN: the largest frame body, the prefix not counted. */
#define MFE_MAX_FRAME_LEN (1024u * 1024u)

/* BLOB_CHUNK_LEN: the most octets of blob content in one BlobPut or one
 * BlobGet answer. */
#define MFE_BLOB_CHUNK_LEN (256u * 1024u)

/* BOOT_LEN: the octets of AgentHello's `boot`. */
#define MFE_BOOT_LEN 16u

/* MAX_INSTANCE_LEN: the most octets of the hello's `instance`. */
#define MFE_MAX_INSTANCE_LEN 64u

/* MAX_FRONT_END_LEN: the most octets of the hello's `frontEnd`. */
#define MFE_MAX_FRONT_END_LEN 64u

/* MAX_SECRET_LEN: the most octets of the hello's `credential` and of
 * Login's `secret`. */
#define MFE_MAX_SECRET_LEN 256u

/* MAX_SCRAM_LEN: the most octets of a SCRAM message. */
#define MFE_MAX_SCRAM_LEN 1024u

/* MAX_KEY_LEN: the most octets of a store key named in a request. */
#define MFE_MAX_KEY_LEN 255u

/* MAX_CAPABILITY_LEN: the most octets of an Error's `capability`. */
#define MFE_MAX_CAPABILITY_LEN 64u

/* MAX_LIST_LEN: the most items of an array in a request. */
#define MFE_MAX_LIST_LEN 1024u

/* cbor::MAX_DEPTH (mimid-live): the most arrays and maps nested in one
 * frame, the frame's own map counted. */
#define MFE_MAX_DEPTH 16u

/* MAX_RECORD_DEPTH: how deep a record image may nest, itself counted. */
#define MFE_MAX_RECORD_DEPTH 13u

/* flow::MAX_OUTSTANDING: the most requests outstanding on a connection.
 * The library refuses to queue one more (MFE_EBUSY). */
#define MFE_MAX_OUTSTANDING 16u

/* flow::MAX_CONNECTIONS: the most front-end connections an agent holds.
 * The agent's to enforce; here for reference. */
#define MFE_MAX_CONNECTIONS 8u

/* flow::HELLO_TIMEOUT, in seconds: how long the agent waits for the
 * hello. */
#define MFE_HELLO_TIMEOUT_S 10u

/* flow::MAX_SCRAM_SESSIONS: SCRAM exchanges open at once on a
 * connection. The agent's to enforce. */
#define MFE_MAX_SCRAM_SESSIONS 4u

/* flow::SCRAM_SESSION_LIFETIME, in seconds. */
#define MFE_SCRAM_SESSION_LIFETIME_S 60u

/* flow::SOCKET_NAME: the socket's file name in the agent's state
 * directory. */
#define MFE_SOCKET_NAME "frontend.sock"

#endif /* MIMIDFE_LIMITS_H */
