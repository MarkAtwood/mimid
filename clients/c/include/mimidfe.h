/* SPDX-License-Identifier: Apache-2.0 */
/*
 * libmimidfe: a client of the mimid front-end protocol, version 1, in
 * C99; its decoders read versions 2 and 3 as well (decisions mimid-1wgh.382, mimid-1wgh.369) (docs/design/agent-frontend-protocol.md §4; decision
 * mimid-1wgh.271).
 *
 * A front end opens a connection to the agent, says FrontEndHello with
 * a credential and is answered AgentHello; it loads the records (Load:
 * Records frames, then Loaded), subscribes to the change feed
 * (Subscribe: Changed frames) and sends the user's actions as requests,
 * each answered by Answer or Error with the same id.
 *
 * The connection is the caller's (decision mimid-1wgh.336): the agent's
 * Unix socket, plain TCP to its loopback [frontend] listen, or TLS to its
 * [frontend] listen_tls through the caller's own TLS. The library opens
 * nothing and has no TLS and no WebSocket.
 *
 * The library does no I/O of its own beyond the two calls that make one
 * read(2) or one send(2) on a POSIX descriptor the caller owns, a Unix or
 * TCP socket, and it starts no threads. The caller watches the
 * connection (poll(2), a GIOChannel, libpurple's purple_input_add) and,
 * when it is readable, calls mfe_conn_read_fd (or reads itself and calls
 * mfe_conn_feed), then takes messages with mfe_conn_next until there is
 * none; while mfe_conn_want_write is true and it is writable, it calls
 * mfe_conn_write_fd (or writes what mfe_conn_output gives itself and
 * calls mfe_conn_consumed). Over TLS, and on Windows, the caller does
 * the reading and writing and uses only mfe_conn_feed, mfe_conn_output
 * and mfe_conn_consumed; the README has a worked example over OpenSSL
 * and the tunnels that serve a front end with no TLS of its own. Nothing
 * blocks unless the caller's connection does.
 *
 * The two descriptor calls exist only where MFE_HAVE_FD is 1, which is
 * on POSIX systems (below). On Windows (MSVC, MinGW) they are neither
 * declared nor defined, and the library includes no POSIX header, so it
 * builds against the Windows headers with the rest of it unchanged.
 *
 * Every frame read is checked as strictly as the agent's Rust decoder
 * checks it (crates/mimid-frontend), with the same refusals; every frame
 * written is in the core deterministic encoding, keys sorted, and is
 * checked by the same decoder before it is queued.
 *
 * Record images (Records, Changed, results) are not typed here: they are
 * maps read by key (decision mimid-1wgh.261). Members a reader does not
 * know are skipped. A record whose image does not fit in a frame comes as
 * its stub instead, in Records, in Changed and in a History page: its
 * type, key, size and room, no image (decision mimid-1wgh.275 item 4;
 * decision mimid-1wgh.346; mfe_stub_entry). A front end shows it as too
 * large to show, never as nothing. An action's result leaves it out: its
 * Changed carries the stub.
 *
 * Not thread-safe: use one mfe_conn from one thread.
 */
#ifndef MIMIDFE_H
#define MIMIDFE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "mimidfe_limits.h"

/* 1 where mfe_conn_read_fd and mfe_conn_write_fd exist, 0 where they do
 * not. It is 1 where the compiler says the target is Unix (__unix__ or
 * __unix: Linux, the BSDs, Solaris, Cygwin and MSYS2) or macOS (__APPLE__
 * and __MACH__), and 0 elsewhere, Windows (MSVC, MinGW) among them. A
 * build may define it itself, 1 for a POSIX target the test misses, 0 to
 * leave the descriptor calls out; it must then be the same for the
 * library and for every program that includes this header. */
#ifndef MFE_HAVE_FD
#if defined(__unix__) || defined(__unix) || (defined(__APPLE__) && defined(__MACH__))
#define MFE_HAVE_FD 1
#else
#define MFE_HAVE_FD 0
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Status codes returned by the functions below. 0 is success.         */

#define MFE_OK 0
/* Memory could not be allocated. */
#define MFE_ENOMEM (-1)
/* An argument is not usable: NULL, over a limit, or a request the
 * protocol's decoder refuses (the mfe_decode_error says why). */
#define MFE_EINVAL (-2)
/* The agent sent something that is no message of this version, or one
 * the connection did not expect. The connection is unusable: close it. */
#define MFE_EPROTO (-3)
/* MFE_MAX_OUTSTANDING requests are outstanding already. */
#define MFE_EBUSY (-4)
/* The peer closed the connection (read(2) returned 0). */
#define MFE_ECLOSED (-5)
/* read(2) or send(2) failed; errno says why. */
#define MFE_EIO (-6)
/* The call is out of order, such as a request before the hello. */
#define MFE_ESTATE (-7)

/* A short English description of a status code. */
const char *mfe_strerror(int status);

/* ------------------------------------------------------------------ */
/* Values: one CBOR data item of the protocol's profile (§4.2).        */

typedef enum mfe_type {
    MFE_UINT = 0, /* major type 0 */
    MFE_NINT,     /* major type 1: the value is -1 - n */
    MFE_BYTES,    /* major type 2 */
    MFE_TEXT,     /* major type 3, UTF-8, not NUL-terminated */
    MFE_ARRAY,    /* major type 4 */
    MFE_MAP,      /* major type 5, text keys only */
    MFE_BOOL,     /* simple values 20 and 21 */
    MFE_NULL      /* simple value 22 */
} mfe_type;

typedef struct mfe_value mfe_value;

/*
 * A value. Read it; do not change one the library gave you.
 *
 * - MFE_UINT: n is the value. MFE_NINT: the value is -1 - n.
 * - MFE_BOOL: n is 0 or 1.
 * - MFE_BYTES, MFE_TEXT: n octets at bytes. Text may hold NUL, bidi
 *   controls and zero-width characters: it is data, shown safely by the
 *   caller.
 * - MFE_ARRAY: n items, first and each one's next.
 * - MFE_MAP: n pairs; first is the first key, its next the key's value,
 *   whose next is the following key, and so on.
 */
struct mfe_value {
    mfe_type type;
    uint64_t n;
    const uint8_t *bytes;
    mfe_value *first;
    mfe_value *next;
    unsigned flags; /* the library's */
};

/* The value of member `key` (a NUL-terminated name) of `map`, or NULL if
 * map is not a map or has no such member. */
const mfe_value *mfe_get(const mfe_value *map, const char *key);

/* Item `i` of `array`, or NULL. */
const mfe_value *mfe_at(const mfe_value *array, size_t i);

/* Each stores the value and returns true if `v` is of that kind, and
 * returns false otherwise (v may be NULL). mfe_as_int takes major type
 * 0 or 1 within int64_t. */
bool mfe_as_uint(const mfe_value *v, uint64_t *out);
bool mfe_as_int(const mfe_value *v, int64_t *out);
bool mfe_as_bool(const mfe_value *v, bool *out);
bool mfe_as_text(const mfe_value *v, const char **text, size_t *len);
bool mfe_as_bytes(const mfe_value *v, const uint8_t **bytes, size_t *len);
bool mfe_is_null(const mfe_value *v);

/* Whether `v` is text equal to the NUL-terminated `s`. */
bool mfe_text_eq(const mfe_value *v, const char *s);

/* A NUL-terminated copy of text `v`, to free with free(3); NULL if v is
 * not text, holds a NUL, or memory runs out. */
char *mfe_text_dup(const mfe_value *v);

/* ------------------------------------------------------------------ */
/* Building values, for requests. Each map or array made here is the    */
/* caller's until it is passed to a function that takes it.             */

mfe_value *mfe_map_new(void);
mfe_value *mfe_array_new(void);

/* Frees a value built here, and everything in it. Byte strings are
 * zeroed first, since a credential may be one. NULL is allowed. */
void mfe_value_free(mfe_value *built);

/* Adds member `key` to `map`, copying text and bytes. Each returns
 * MFE_OK, MFE_ENOMEM, or MFE_EINVAL if map is not a built map. A key
 * added twice is refused when the request is checked (DuplicateKey). */
int mfe_put_uint(mfe_value *map, const char *key, uint64_t n);
int mfe_put_int(mfe_value *map, const char *key, int64_t n);
int mfe_put_bool(mfe_value *map, const char *key, bool b);
int mfe_put_null(mfe_value *map, const char *key);
int mfe_put_text(mfe_value *map, const char *key, const char *text, size_t len);
int mfe_put_textz(mfe_value *map, const char *key, const char *text);
int mfe_put_bytes(mfe_value *map, const char *key, const uint8_t *bytes, size_t len);
/* Adds `child` (a built map or array) as member `key`; map takes it,
 * even on failure. */
int mfe_put_value(mfe_value *map, const char *key, mfe_value *child);

/* Appends to `array`, copying text; array takes `child`, even on
 * failure. */
int mfe_push_text(mfe_value *array, const char *text, size_t len);
int mfe_push_textz(mfe_value *array, const char *text);
int mfe_push_value(mfe_value *array, mfe_value *child);

/* The core deterministic encoding (RFC 8949 §4.2.1) of `v`, built or
 * decoded: shortest heads, each map's keys sorted by their encoded
 * bytes. Written with TinyCBOR. *out is malloc'd, to free with free(3). */
int mfe_encode(const mfe_value *v, uint8_t **out, size_t *len);

/* ------------------------------------------------------------------ */
/* The protocol's closed sets.                                          */

/* Request types, `t` of a request, in the CDDL's order (§4.3). */
typedef enum mfe_op {
    MFE_OP_NONE = 0,
    MFE_OP_LOAD, MFE_OP_SUBSCRIBE, MFE_OP_HISTORY, MFE_OP_ATTACHMENT_LINK,
    MFE_OP_BLOB_PUT, MFE_OP_BLOB_GET, MFE_OP_BLOB_INFO, MFE_OP_SERVICE,
    MFE_OP_LOGIN, MFE_OP_SCRAM_START, MFE_OP_SCRAM_FINISH,
    MFE_OP_PING, MFE_OP_RECORD_COUNTS,
    MFE_OP_CREATE_ROOM, MFE_OP_OPEN_DIRECT, MFE_OP_CHANGE_MEMBERS,
    MFE_OP_SET_SUBJECT, MFE_OP_LEAVE, MFE_OP_FORGET_ROOM, MFE_OP_HIDE_ROOM,
    MFE_OP_SEND, MFE_OP_EDIT, MFE_OP_RETRACT, MFE_OP_REACT, MFE_OP_UNREACT,
    MFE_OP_DELETE_MESSAGE, MFE_OP_BAN, MFE_OP_SET_BAN_TERMS, MFE_OP_UNBAN,
    MFE_OP_KICK, MFE_OP_REPORT, MFE_OP_ADD_PERSON, MFE_OP_RENAME_PERSON,
    MFE_OP_BLOCK_PERSON, MFE_OP_FORGET_PERSON, MFE_OP_SET_READ_POSITION,
    MFE_OP_FORGET_READ_POSITION, MFE_OP_SET_MESSAGE_EXPIRY, MFE_OP_MARK_READ,
    MFE_OP_ALLOW, MFE_OP_DENY, MFE_OP_CONSENTS, MFE_OP_DEVICES,
    MFE_OP_FORGET_DEVICE, MFE_OP_ACCEPT_INVITE, MFE_OP_DECLINE_INVITE,
    MFE_OP_START_CALL, MFE_OP_SEND_CALL_SIGNAL,
    /* The room catalogue and a room's access (decision mimid-1wgh.345). */
    MFE_OP_LOOKUP_ROOM, MFE_OP_JOIN_CATALOGUE_ROOM,
    MFE_OP_FORGET_CATALOGUE_ROOM, MFE_OP_SET_ROOM_ACCESS,
    /* Version 2 (decision mimid-1wgh.382): an agent of version 1 refuses
     * it, and this library's connection says version 1. */
    MFE_OP_CREDENTIAL_ACTIVE
} mfe_op;

/* `change` of Changed. */
typedef enum mfe_change {
    MFE_CHANGE_NONE = 0,
    MFE_CHANGE_PERSON_ADDED, MFE_CHANGE_PERSON_CHANGED,
    MFE_CHANGE_PERSON_FORGOTTEN, MFE_CHANGE_CLIENT_ADDED,
    MFE_CHANGE_CLIENT_CHANGED, MFE_CHANGE_CLIENT_FORGOTTEN,
    MFE_CHANGE_ROOM_ADDED, MFE_CHANGE_ROOM_CHANGED, MFE_CHANGE_ROOM_LEFT,
    MFE_CHANGE_ROOM_FORGOTTEN, MFE_CHANGE_SYSTEM_CHAT_ADDED,
    MFE_CHANGE_SYSTEM_CHAT_FORGOTTEN, MFE_CHANGE_CALL_SIGNAL,
    MFE_CHANGE_MESSAGE_ADDED, MFE_CHANGE_MESSAGE_CHANGED,
    MFE_CHANGE_MESSAGE_DELETED, MFE_CHANGE_MESSAGE_EXPIRED,
    MFE_CHANGE_BAN_ADDED, MFE_CHANGE_BAN_CHANGED, MFE_CHANGE_BAN_LIFTED,
    MFE_CHANGE_INVITE_PENDING, MFE_CHANGE_INVITE_GONE,
    MFE_CHANGE_READ_POSITION_MOVED, MFE_CHANGE_READ_POSITION_FORGOTTEN,
    MFE_CHANGE_CATALOGUE_CHANGED
} mfe_change;

/* `code` of Error. */
typedef enum mfe_error_code {
    MFE_CODE_NONE = 0,
    MFE_CODE_BAD_MESSAGE, MFE_CODE_UNSUPPORTED_VERSION, MFE_CODE_UNAUTHORIZED,
    MFE_CODE_TOO_LARGE, MFE_CODE_RATE_LIMITED, MFE_CODE_SERVER_FAIL,
    MFE_CODE_INVALID_ARGUMENTS, MFE_CODE_NOT_FOUND, MFE_CODE_NOT_ALLOWED,
    MFE_CODE_FORBIDDEN, MFE_CODE_REFUSED, MFE_CODE_SERVER_UNAVAILABLE,
    MFE_CODE_BUSY
} mfe_error_code;

/* `type` of a record in Records. */
typedef enum mfe_record_type {
    MFE_RECORD_NONE = 0,
    MFE_RECORD_ACCOUNT, MFE_RECORD_ROOM, MFE_RECORD_MESSAGE,
    MFE_RECORD_PERSON, MFE_RECORD_CLIENT, MFE_RECORD_BAN,
    MFE_RECORD_SYSTEM_CHAT, MFE_RECORD_READ_POSITION, MFE_RECORD_INVITE,
    MFE_RECORD_CATALOGUE
} mfe_record_type;

/* The wire name of each, or NULL for NONE or a value out of range. */
const char *mfe_op_name(mfe_op op);
const char *mfe_change_name(mfe_change change);
const char *mfe_error_code_name(mfe_error_code code);
const char *mfe_record_type_name(mfe_record_type type);
/* The op named `t` (NUL-terminated), or MFE_OP_NONE. */
mfe_op mfe_op_of(const char *t);

/* ------------------------------------------------------------------ */
/* Why bytes are not a message: the refusals of the Rust decoder,       */
/* mimid_live::cbor::CborError and mimid_frontend::DecodeError, one     */
/* for one, plus the frame reader's and the connection's own.           */

typedef enum mfe_error_kind {
    MFE_E_NONE = 0,
    /* CborError */
    MFE_E_CBOR_TRUNCATED,
    MFE_E_CBOR_TRAILING_BYTES, /* n: how many */
    MFE_E_CBOR_INDEFINITE,
    MFE_E_CBOR_NOT_SHORTEST,
    MFE_E_CBOR_RESERVED,
    MFE_E_CBOR_INVALID_UTF8,
    MFE_E_CBOR_DUPLICATE_KEY,
    MFE_E_CBOR_UNSUPPORTED, /* major, info */
    MFE_E_CBOR_TOO_DEEP,
    MFE_E_CBOR_NON_TEXT_KEY,
    /* DecodeError */
    MFE_E_NOT_CANONICAL,
    MFE_E_TOO_LARGE,         /* n: the body's length */
    MFE_E_NOT_A_MAP,         /* member */
    MFE_E_UNKNOWN_VERSION,   /* n */
    MFE_E_UNKNOWN_TYPE,      /* value */
    MFE_E_MISSING_MEMBER,    /* member */
    MFE_E_WRONG_TYPE,        /* member */
    MFE_E_UNKNOWN_VALUE,     /* member, value */
    MFE_E_BAD_LENGTH,        /* member, n: the limit */
    MFE_E_TOO_MANY,          /* member, n: the limit */
    MFE_E_NOT_A_RECORD_IMAGE,/* member: which rule */
    MFE_E_INVALID,           /* member: what */
    /* frame::FrameError */
    MFE_E_FRAME_TOO_LARGE,   /* n: the declared length */
    MFE_E_FRAME_EMPTY,
    /* The connection's: a valid message it did not expect, such as one
     * before AgentHello or an answer to no request (member says which;
     * n is the id, if any). */
    MFE_E_UNEXPECTED
} mfe_error_kind;

#define MFE_ERROR_VALUE_MAX 128

typedef struct mfe_decode_error {
    mfe_error_kind kind;
    const char *member;   /* a static string, or NULL */
    uint64_t n;
    uint8_t major, info;
    /* UNKNOWN_TYPE and UNKNOWN_VALUE: the value read, NUL-terminated,
     * cut at a character boundary to at most MFE_ERROR_VALUE_MAX octets
     * (value_cut says so). */
    char value[MFE_ERROR_VALUE_MAX + 1];
    size_t value_len;
    bool value_cut;
    /* The request or message id, if it was read before the error. */
    bool has_id;
    uint64_t id;
} mfe_decode_error;

/* Writes `e` into buf (always NUL-terminated if size > 0) in the form the
 * Rust decoder's Debug output has, e.g. `BadLength { member: "room",
 * max: 255 }` or `Cbor(TrailingBytes(1))`; a value that was cut is
 * followed by `...`. Returns the length it needed, as snprintf does. */
int mfe_decode_error_format(const mfe_decode_error *e, char *buf, size_t size);

/* ------------------------------------------------------------------ */
/* Messages.                                                            */

typedef enum mfe_msg_type {
    MFE_MSG_NONE = 0,
    /* from the agent */
    MFE_MSG_AGENT_HELLO, MFE_MSG_RECORDS, MFE_MSG_LOADED, MFE_MSG_CHANGED,
    MFE_MSG_TOO_OLD, MFE_MSG_ANSWER, MFE_MSG_ERROR,
    MFE_MSG_CREDENTIAL_REVOKED,
    /* from a front end */
    MFE_MSG_FRONT_END_HELLO, MFE_MSG_REQUEST
} mfe_msg_type;

/*
 * One decoded message. `map` holds every member, those the CDDL does not
 * name included (`extra` counts them); the fields below are what the
 * library read and checked, by type:
 *
 * AGENT_HELLO  v, boot (MFE_BOOT_LEN octets), user
 * RECORDS      id, records: an array of {type, record}, read with
 *              mfe_record_entry, and of stubs, read with mfe_stub_entry
 * LOADED       id, seq
 * CHANGED      seq, change, key (the record's key; the room for
 *              CALL_SIGNAL; the room URI, `uri`, for CATALOGUE_CHANGED,
 *              of any length; NULL for INVITE_PENDING and INVITE_GONE,
 *              whose `number` is in map), record (or NULL), stub (or
 *              NULL; never with record), read with mfe_stub_entry
 * TOO_OLD      id
 * ANSWER       id, result (or NULL), the shape §4.4 gives per request;
 *              a History page read with mfe_history_page
 * ERROR        has_id/id, code, text (or NULL), capability (or NULL;
 *              with MFE_CODE_NOT_ALLOWED only: the room-policy-04
 *              capability the user's role lacks), hub (with
 *              MFE_CODE_REFUSED only: the room's hub refused the update;
 *              decision mimid-1wgh.348)
 * CREDENTIAL_REVOKED  credential
 * FRONT_END_HELLO     v
 * REQUEST      id, op
 *
 * For a message mfe_conn_next returns, request_op and request_data name
 * the request it belongs to (MFE_OP_NONE and NULL for one pushed with no
 * id: Changed, CredentialRevoked, an Error refusing the hello).
 */
typedef struct mfe_message {
    mfe_msg_type type;
    const mfe_value *map;
    bool has_id;
    uint64_t id;
    uint64_t v;
    const uint8_t *boot;
    const mfe_value *user;
    const mfe_value *records;
    uint64_t seq;
    mfe_change change;
    const mfe_value *key;
    const mfe_value *record;
    const mfe_value *stub;
    const mfe_value *result;
    mfe_error_code code;
    const mfe_value *text;
    const mfe_value *capability;
    bool hub;
    int64_t credential;
    mfe_op op;
    size_t extra;
    mfe_op request_op;
    void *request_data;
    void *priv_; /* the library's */
} mfe_message;

/* Decodes one frame body (the length prefix not included) sent by the
 * agent, or by a front end. On success *out is a message to free with
 * mfe_message_free; on failure *out is NULL, `err` (if not NULL) says
 * why, and the return is MFE_EPROTO or MFE_ENOMEM. The body is copied. */
int mfe_decode_agent(const uint8_t *body, size_t len, mfe_message **out,
                     mfe_decode_error *err);
int mfe_decode_front_end(const uint8_t *body, size_t len, mfe_message **out,
                         mfe_decode_error *err);

void mfe_message_free(mfe_message *m);

/* Reads entry `entry` of a Records message's `records`: its type and its
 * image. Returns false if entry is a stub (read it with mfe_stub_entry)
 * or no entry; in a message the library decoded it is one or the other. */
bool mfe_record_entry(const mfe_value *entry, mfe_record_type *type,
                      const mfe_value **image);

/* A record sent as its stub because its image does not fit in a frame
 * (decision mimid-1wgh.275 item 4): no image, only these. */
typedef struct mfe_record_stub {
    mfe_record_type type;
    const mfe_value *key;   /* text: the record's key */
    uint64_t size;          /* octets of the record's image, encoded */
    const mfe_value *room;  /* text: the room it belongs to, or NULL */
} mfe_record_stub;

/* Reads a stub: an entry of a Records message's `records`, a Changed
 * message's `stub`, or an entry of a History page's `messages`. Returns
 * false if `entry` is not one; *stub (if not NULL) points into entry,
 * which must outlive it. */
bool mfe_stub_entry(const mfe_value *entry, mfe_record_stub *stub);

/* Reads the result of an Answer to History (request_op MFE_OP_HISTORY):
 * {messages, more}, checked as strictly as the Rust decoder checks it
 * (mimid-frontend's HistoryPage), with the same refusals. *messages (if
 * not NULL) is its array, oldest first, pointing into result: each entry
 * a message's image, or, if mfe_stub_entry reads it, the stub of a
 * message too large for a frame, whose type is always
 * MFE_RECORD_MESSAGE: a stub of any other type is refused (decision
 * mimid-1wgh.346 item 2). *more (if not
 * NULL) says whether there are more beyond the page. MFE_OK, MFE_EPROTO
 * (err, if not NULL, says why) or MFE_EINVAL for a NULL result. */
int mfe_history_page(const mfe_value *result, const mfe_value **messages,
                     bool *more, mfe_decode_error *err);

/* The image's top-level `key`, if it is text: the record's key. */
const mfe_value *mfe_record_key(const mfe_value *image);

/* ------------------------------------------------------------------ */
/* Requests.                                                            */

/* A new request map of type `op`, holding "t" and nothing else; add its
 * members with mfe_put_* (the CDDL of §4.3 names them). NULL if op is not
 * a request type or memory runs out. */
mfe_value *mfe_request_new(mfe_op op);

/* Sets `id` in `request` (a built map holding "t"), encodes it and checks
 * the body with mfe_decode_front_end, so that nothing the agent would
 * refuse for its shape is sent; *frame (malloc'd) is the frame, length
 * prefix included. Does not take `request`. MFE_EINVAL with `err` filled
 * if the check refuses it. */
int mfe_request_frame(mfe_value *request, uint64_t id, uint8_t **frame,
                      size_t *len, mfe_decode_error *err);

/* A ULID (26 characters of Crockford base32 and a NUL) from a time in
 * milliseconds since the Unix epoch (48 bits used) and 10 random octets:
 * the shape of the keys Store::new_key makes, for requests that make a
 * record. The caller supplies the randomness and the time. */
void mfe_ulid(uint64_t ms, const uint8_t random[10], char out[27]);

/* ------------------------------------------------------------------ */
/* Frames: a 4-octet big-endian length, then that many octets.          */

typedef struct mfe_frames {
    uint8_t *buf;
    size_t len, cap;
    size_t want;       /* the body length being read, once its prefix is in */
    bool have_want;
    bool failed;
    mfe_decode_error error;
} mfe_frames;

void mfe_frames_init(mfe_frames *r);
void mfe_frames_clear(mfe_frames *r);
/* Adds bytes read; ignored after a failure. */
int mfe_frames_push(mfe_frames *r, const uint8_t *bytes, size_t len);
/* How many more octets the next frame needs: read no more than this to
 * hold at most one frame and the next prefix. At least 1. */
size_t mfe_frames_wanted(const mfe_frames *r);
/* The octets held and not yet returned. */
size_t mfe_frames_buffered(const mfe_frames *r);
/* 1 and the next whole body in *body (malloc'd, *len octets), 0 if none
 * is whole yet, MFE_EPROTO for a prefix over MFE_MAX_FRAME_LEN or of 0
 * (refused before any of the body is held, and at every call after),
 * MFE_ENOMEM. */
int mfe_frames_next(mfe_frames *r, uint8_t **body, size_t *len,
                    mfe_decode_error *err);

/* ------------------------------------------------------------------ */
/* A connection to the agent.                                           */

typedef struct mfe_conn mfe_conn;

mfe_conn *mfe_conn_new(void);
/* Frees the connection, its queued output and its outstanding requests'
 * slots (not their request_data). Does not close any descriptor. */
void mfe_conn_free(mfe_conn *c);

/* Queues FrontEndHello: `front_end` (1 to MFE_MAX_FRONT_END_LEN octets,
 * "purple", "irc", ...), `instance` (1 to MFE_MAX_INSTANCE_LEN; one
 * connection per instance) and the credential, the agent token or an app
 * password (1 to MFE_MAX_SECRET_LEN octets). Call it once, first. */
int mfe_conn_hello(mfe_conn *c, const char *front_end, const char *instance,
                   const uint8_t *credential, size_t credential_len,
                   mfe_decode_error *err);

/* Queues `request` (from mfe_request_new) with the next free id, stored
 * in *id if id is not NULL; `data` comes back as request_data on every
 * message that answers it. Takes `request`, even on failure. MFE_EBUSY
 * past MFE_MAX_OUTSTANDING, MFE_ESTATE before mfe_conn_hello or after a
 * failure, MFE_EINVAL (err says why) for a request the decoder refuses. */
int mfe_conn_send(mfe_conn *c, mfe_value *request, void *data, uint64_t *id,
                  mfe_decode_error *err);

/* Load, Subscribe from `from`, and Ping: mfe_conn_send of the request. */
int mfe_conn_load(mfe_conn *c, void *data, uint64_t *id);
int mfe_conn_subscribe(mfe_conn *c, uint64_t from, void *data, uint64_t *id);
int mfe_conn_ping(mfe_conn *c, void *data, uint64_t *id);

/* Output: whether bytes are queued, and the queued bytes themselves; the
 * caller writes some and says how many with mfe_conn_consumed (they are
 * zeroed, since a credential may be among them). */
bool mfe_conn_want_write(const mfe_conn *c);
size_t mfe_conn_output(const mfe_conn *c, const uint8_t **bytes);
void mfe_conn_consumed(mfe_conn *c, size_t n);
#if MFE_HAVE_FD
/* One send(2) (MSG_NOSIGNAL where there is one) of the queued bytes to
 * `fd`, a POSIX descriptor (a Unix or TCP socket; not a Winsock SOCKET,
 * and not a TLS connection, whose caller writes mfe_conn_output's bytes
 * itself): MFE_OK (EAGAIN and EINTR count as having written nothing) or
 * MFE_EIO. */
int mfe_conn_write_fd(mfe_conn *c, int fd);
#endif

/* Input: at most how many octets to read next (mfe_frames_wanted), bytes
 * read by the caller (over TLS, the plaintext), or one read(2) of at most
 * that many from `fd`, a POSIX descriptor as for mfe_conn_write_fd:
 * MFE_OK (EAGAIN and EINTR read nothing), MFE_ECLOSED at end of file,
 * MFE_EIO. mfe_conn_read_fd, like mfe_conn_write_fd, exists only where
 * MFE_HAVE_FD is 1. */
size_t mfe_conn_wanted(const mfe_conn *c);
int mfe_conn_feed(mfe_conn *c, const uint8_t *bytes, size_t len);
#if MFE_HAVE_FD
int mfe_conn_read_fd(mfe_conn *c, int fd);
#endif

/* The next message received: 1 and *out (free with mfe_message_free),
 * 0 if no whole frame is in, or an error, after which the connection is
 * unusable (MFE_EPROTO with err filled: a frame the decoder refuses, or a
 * message out of place; MFE_ENOMEM, the frame being read lost with it). Answers are matched to their requests by id: an
 * Answer, an Error with an id, Loaded or TooOld ends its request; a
 * Subscribe answered stays this connection's subscription, whose id a
 * later TooOld may carry. */
int mfe_conn_next(mfe_conn *c, mfe_message **out, mfe_decode_error *err);

/* After AgentHello: the store's boot (MFE_BOOT_LEN octets) and the
 * user's URI (NUL-terminated); NULL before. */
const uint8_t *mfe_conn_boot(const mfe_conn *c);
const char *mfe_conn_user(const mfe_conn *c);

/* How many requests are outstanding. */
size_t mfe_conn_outstanding(const mfe_conn *c);

#ifdef __cplusplus
}
#endif

#endif /* MIMIDFE_H */
