# libmimidfe: the front-end protocol in C

A C99 client of the protocol between the mimid agent and a front end
that runs as its own program: CBOR frames over the agent's Unix socket
(`docs/design/agent-frontend-protocol.md` §4; decision mimid-1wgh.271).
It is for front ends written in C, the first being the libpurple plugin
of `docs/design/purple-mimi.md`.

Licence: Apache-2.0, as the rest of mimid; the vendored TinyCBOR is MIT
(`vendor/tinycbor/LICENSE`). Both may be linked into a GPL-3.0-or-later
program such as purple-mimi.

## What it does

- Frames: a 4-octet big-endian length, then one CBOR map. A length over
  `MFE_MAX_FRAME_LEN` (1 MiB) or of 0 is refused on its four octets,
  before any of the body is held.
- The hello, with the agent token or an app password as its credential,
  and the agent's answer (its boot and the user's URI).
- Requests, each given the next free id, at most `MFE_MAX_OUTSTANDING`
  (16) at once, and each answer matched to its request by id: `Records`
  and `Loaded` to `Load`, the `Answer` of `Subscribe` making it the
  connection's subscription (whose id a later `TooOld` may carry).
- Every frame read is decoded as strictly as the agent's Rust decoder
  (`crates/mimid-frontend`) decodes it, with the same refusals in the
  same order: the CBOR profile of §4.2 (shortest forms, keys sorted,
  definite lengths, text keys, no tags or floats, at most 16 deep,
  UTF-8), then each message's members and limits. Every named limit is
  in `include/mimidfe_limits.h`.
- Every frame written goes through TinyCBOR's encoder in the core
  deterministic encoding, keys sorted, and is checked by the same
  decoder before it is queued: the library sends nothing the agent would
  refuse for its shape.
- Records (`Records`, `Changed`, results) are not typed: they are maps
  read by key with `mfe_get` (decision mimid-1wgh.261). Members a
  reader does not know are there and can be skipped.
- A record whose image does not fit in a frame comes as its stub, in
  `Records` and as `Changed`'s `stub`: its type, key, size and room, no
  image (decision mimid-1wgh.275 item 4). `mfe_stub_entry` reads it; a
  front end shows it as too large to show, never as nothing.

## The API in one example

There are no threads and no blocking I/O in the library. The caller owns
the socket, makes it non-blocking, watches it, and feeds and drains the
connection around it (`tests/mfe_live.c` is a whole program):

```c
mfe_conn *c = mfe_conn_new();
mfe_decode_error err;
mfe_conn_hello(c, "purple", "purple-1", token, token_len, &err);

/* when fd is writable and mfe_conn_want_write(c): */
mfe_conn_write_fd(c, fd);             /* one send(2) */

/* when fd is readable: */
if (mfe_conn_read_fd(c, fd) == MFE_ECLOSED) { /* the agent went away */ }
mfe_message *m;
while (mfe_conn_next(c, &m, &err) == 1) {
    switch (m->type) {
    case MFE_MSG_AGENT_HELLO: mfe_conn_load(c, NULL, NULL); break;
    case MFE_MSG_LOADED:      mfe_conn_subscribe(c, m->seq, NULL, NULL); break;
    case MFE_MSG_CHANGED:
        if (m->change == MFE_CHANGE_MESSAGE_ADDED && m->record) {
            const mfe_value *body = mfe_get(m->record, "body");
            /* ... */
        } else if (m->change == MFE_CHANGE_MESSAGE_ADDED && m->stub) {
            mfe_record_stub stub;
            mfe_stub_entry(m->stub, &stub);
            /* "a message too large to show here", in stub.room */
        }
        break;
    default: break;
    }
    mfe_message_free(m);
}

/* a user's action: */
mfe_value *r = mfe_request_new(MFE_OP_SEND);
mfe_put_textz(r, "key", key);   /* mfe_ulid makes one */
mfe_put_textz(r, "room", room);
mfe_put_text(r, "text", text, text_len);
mfe_conn_send(c, r, my_data, &id, &err);   /* takes r */
```

With GLib, `g_io_add_watch` on a `GIOChannel` for the descriptor, with
`G_IO_OUT` added while `mfe_conn_want_write` is true, is all the glue
the loop needs; on libpurple 2, `purple_input_add`.

`mfe_conn_next` returns 1 with a message, 0 when no whole frame is in,
and an error after which the connection is unusable (close it and
reconnect: a front end whose saved boot differs from the new hello's
loads again, decision mimid-1wgh.263).

## Building

There is no build system of its own. Compile `src/*.c` with
`vendor/tinycbor/src/cborencoder.c` and
`vendor/tinycbor/src/cborerrorstrings.c`, C99, with
`-DCBOR_NO_FLOATING_POINT` and these include directories: `include`,
`src`, `vendor/tinycbor/src`, `vendor/tinycbor/generated`. For example:

```sh
cc -std=c99 -O2 -DCBOR_NO_FLOATING_POINT \
   -I include -I src -I vendor/tinycbor/src -I vendor/tinycbor/generated \
   -c src/*.c vendor/tinycbor/src/cborencoder.c vendor/tinycbor/src/cborerrorstrings.c
ar rcs libmimidfe.a *.o
```

A program includes `mimidfe.h`. The library needs POSIX for
`mfe_conn_read_fd` and `mfe_conn_write_fd` only; everything else is ISO
C99.

## Tests

`cargo test -p mimid-frontend-ctest` (crate `crates/mimid-frontend-ctest`)
compiles this directory with the cc crate, warnings as errors, under
AddressSanitizer, UndefinedBehaviorSanitizer and LeakSanitizer where the
compiler has them, and runs `tests/mfe_tool.c` and `tests/mfe_live.c` as
child processes:

- every fixture of the Rust crate decoded by both decoders, the two
  dumps compared and the C re-encoding byte-identical; requests built
  through the C API compared with hand-encoded fixtures;
- every hostile case of the Rust crate, and sweeps of every message with
  each member removed or replaced and every fixture cut short or with an
  octet replaced, refused by both for the same reason;
- the limits here compared with the Rust constants;
- `mfe-live` against a running daemon: hello, Load, Subscribe, a room
  made, a message sent and seen as `Changed`.

## Limitations

- A decoded frame costs about 48 octets per CBOR item, so a hostile 1 MiB
  frame of one-octet items holds about 48 MiB until it is refused or
  freed. Duplicate map keys are found by comparing each key with the
  ones before it, as the Rust decoder does, so a map of very many keys
  is slow to check.
- A refused value is kept to 128 octets in `mfe_decode_error`
  (`MFE_ERROR_VALUE_MAX`).
- One `mfe_conn` belongs to one thread.
- No request has a typed builder beyond `Load`, `Subscribe` and `Ping`:
  the others are maps built with `mfe_put_*`, whose members the CDDL of
  §4.3 names, checked before they are sent.
- Windows is not supported: the agent's socket is a Unix socket.
