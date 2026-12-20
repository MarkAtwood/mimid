# libmimidfe: the front-end protocol in C

A C99 client of the protocol between the mimid agent and a front end
that runs as its own program: CBOR frames over a connection to the
agent (`docs/design/agent-frontend-protocol.md` §4; decision
mimid-1wgh.271), which is its Unix socket, plain TCP to its loopback
`[frontend] listen`, or TLS to its `[frontend] listen_tls` through the
caller's own TLS (decision mimid-1wgh.336; [Connections](#connections)).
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
  `Records`, as `Changed`'s `stub` and in a `History` page's
  `messages`: its type, key, size and room, no image (decision
  mimid-1wgh.275 item 4; decision mimid-1wgh.346). `mfe_stub_entry`
  reads it; a front end shows it as too large to show, never as nothing.
  `mfe_history_page` checks a `History` answer's result as the agent's
  Rust decoder would and gives its `messages` and `more`; a stub there
  is always of a `Message`, and one of any other type is refused
  (decision mimid-1wgh.346 item 2). An action's
  result leaves such a record out; its `Changed` carries the stub.

## The API in one example

There are no threads and no blocking I/O in the library. The caller owns
the connection, makes it non-blocking, watches it, and feeds and drains
the library around it (`tests/mfe_live.c` is a whole program, over the
Unix socket). Here `fd` is a connected Unix or TCP socket; over TLS the
two descriptor calls are replaced as [Connections](#connections) shows:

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

## Connections

The library never opens a connection: the caller makes it, and the
library sees either a descriptor or bytes. The agent offers four
transports, each off by default under `[frontend]` in its
configuration (decision mimid-1wgh.334); a C front end uses three.

- **The Unix socket** (`enabled`; `<state_dir>/frontend.sock`, or
  `path`). The agent takes a connection only from a process of its own
  user. `mfe_conn_read_fd` and `mfe_conn_write_fd` on its descriptor.
- **Plain TCP** (`listen`), on a loopback address only, since the
  frames and the hello's credential are plaintext. On POSIX a connected
  TCP socket's descriptor works with `mfe_conn_read_fd` and
  `mfe_conn_write_fd` as a Unix socket's does: the calls are `read(2)`
  and `send(2)`, which do not care which family the socket is.
- **TLS** (`listen_tls`), on any address, with the certificate of the
  agent's `[tls]`. The library has no TLS of its own: the caller runs
  its TLS over its socket and moves the bytes, handing the plaintext it
  reads to `mfe_conn_feed` and writing what `mfe_conn_output` gives,
  then saying how much went with `mfe_conn_consumed`. This is the
  transport for a front end on another machine, or on Windows.
- **The WebSocket** (`/mimid/frontend`) is not for C: the library has
  no WebSocket client, and a C front end has TCP and TLS, which carry
  the same frames (decision mimid-1wgh.336).

Over TCP and TLS there is no peer uid to check, so the hello's
credential (the agent token or an app password) is the only gate. Over
TLS it goes out only after the handshake, so a caller whose TLS
verifies the agent's certificate (as below) never sends it to anything
else.

### TLS with OpenSSL

An illustration, not compiled by the tests, kept to the signatures of
`include/mimidfe.h`. It uses OpenSSL 1.1.1 or later directly on a
connected, non-blocking TCP socket `fd`, with no BIO of its own. Set up
once, before the first write:

```c
SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
/* A [tls] source of "local-ca": the agent's CA, from its setup page
 * /mimid/ca. "acme": the system's roots instead, with
 * SSL_CTX_set_default_verify_paths(ctx). */
SSL_CTX_load_verify_locations(ctx, "agent-ca.pem", NULL);

SSL *ssl = SSL_new(ctx);
SSL_set_fd(ssl, fd);
SSL_set_tlsext_host_name(ssl, "chat.example.org"); /* a [tls] names entry */
SSL_set1_host(ssl, "chat.example.org");            /* checked against it */
/* mfe_conn_output's buffer may move and grow between a write that has
 * to be repeated and its repetition, and a write may be partial. */
SSL_set_mode(ssl, SSL_MODE_ENABLE_PARTIAL_WRITE |
                      SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
SSL_set_connect_state(ssl); /* the handshake runs in the first call */
```

Then two functions take the place of `mfe_conn_write_fd`, and of
`mfe_conn_read_fd` with the `mfe_conn_next` loop after it:

```c
static bool tls_blocked_on_write; /* the TLS layer waits for POLLOUT */
static size_t tls_retry;          /* an SSL_write_ex to repeat, or 0 */

/* 0 to go on later, -1 to close: the agent closed, or TLS failed. */
static int tls_status(SSL *ssl, int ret)
{
    switch (SSL_get_error(ssl, ret)) {
    case SSL_ERROR_WANT_READ:  tls_blocked_on_write = false; return 0;
    case SSL_ERROR_WANT_WRITE: tls_blocked_on_write = true;  return 0;
    default:                   return -1;
    }
}

/* In place of mfe_conn_write_fd. */
static int tls_flush(mfe_conn *c, SSL *ssl)
{
    while (mfe_conn_want_write(c)) {
        const uint8_t *out;
        size_t len = mfe_conn_output(c, &out), n;
        int ret;
        if (tls_retry)       /* the same length again: the queue's front */
            len = tls_retry; /* is unchanged, requests are added behind */
        ret = SSL_write_ex(ssl, out, len, &n);
        if (ret <= 0) {
            tls_retry = len;
            return tls_status(ssl, ret);
        }
        tls_retry = 0;
        mfe_conn_consumed(c, n);
    }
    return 0;
}

/* In place of mfe_conn_read_fd and the mfe_conn_next loop after it.
 * It reads until OpenSSL wants more from the socket, because what
 * OpenSSL has already decrypted does not make the socket readable. */
static int tls_read(mfe_conn *c, SSL *ssl)
{
    uint8_t buf[16384];
    for (;;) {
        size_t want = mfe_conn_wanted(c), n;
        mfe_decode_error err;
        mfe_message *m;
        int ret, rc;
        if (want > sizeof buf)
            want = sizeof buf;
        ret = SSL_read_ex(ssl, buf, want, &n);
        if (ret <= 0)
            return tls_status(ssl, ret);
        if (mfe_conn_feed(c, buf, n) != MFE_OK)
            return -1;
        while ((rc = mfe_conn_next(c, &m, &err)) == 1) {
            handle(c, m); /* the switch of the example above */
            mfe_message_free(m);
        }
        if (rc < 0)
            return -1;
    }
}
```

The loop watches `fd` for `POLLIN` always, and for `POLLOUT` while
`mfe_conn_want_write(c) || tls_blocked_on_write`; on every wake-up it
calls `tls_read` and then `tls_flush`, and on -1 from either it closes
the connection (`SSL_free`, `close`, `mfe_conn_free`) and makes a new
one later.

Other TLS is moved through the same two places. libpurple 2 has its
own: `purple_ssl_connect` gives a `PurpleSslConnection`, watched with
`purple_ssl_input_add`, whose `purple_ssl_read` feeds `mfe_conn_feed`
and whose `purple_ssl_write` takes `mfe_conn_output`'s bytes, the
certificate checked by libpurple's own verifier
(`docs/design/purple-mimi.md` §5.8). On Windows a program without
OpenSSL can use Schannel (`InitializeSecurityContext`,
`EncryptMessage`, `DecryptMessage`) over a Winsock socket it reads and
writes itself. GnuTLS, mbed TLS and wolfSSL fit the same way.

### A tunnel instead

A front end with no TLS of its own can be given a local endpoint by a
tunnel, which the operator runs and supervises beside it, and then
speaks to that as to the agent's own Unix socket or loopback port.
Each of these verifies the agent's certificate, or logs in by ssh, so
the credential is not sent to anything else:

```sh
# The agent's TLS listener as a loopback TCP port, with stunnel's
# client mode (stunnel.conf):
#   [mimid-frontend]
#   client = yes
#   accept = 127.0.0.1:8486
#   connect = chat.example.org:8487
#   verifyChain = yes
#   CAfile = agent-ca.pem
#   checkHost = chat.example.org

# The same as a Unix socket, with socat:
socat UNIX-LISTEN:"$XDG_RUNTIME_DIR/mimid-fe.sock",fork,mode=600 \
      OPENSSL:chat.example.org:8487,cafile=agent-ca.pem,verify=1

# The agent's Unix socket on another host as a local Unix socket, with
# ssh: the agent's own user logs in, so the agent's uid check passes.
ssh -N -L "$XDG_RUNTIME_DIR/mimid-fe.sock:<state_dir>/frontend.sock" me@agent-host
```

The local end is as open as the place it is made: a loopback port is
open to every user of the machine, and the hello's credential is then
what guards it; a Unix socket in a directory of one's own is open to
that user. Windows has no such tunnel in the base system; stunnel runs
there.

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
`mfe_conn_read_fd` and `mfe_conn_write_fd` only (`read(2)`, `send(2)`,
`write(2)` and `errno`), and builds them only where `MFE_HAVE_FD` is 1;
everything else is ISO C99. `mimidfe.h` sets `MFE_HAVE_FD` to 1 where
the compiler says the target is Unix (`__unix__` or `__unix`: Linux,
the BSDs, Solaris, Cygwin, MSYS2) or macOS (`__APPLE__` and
`__MACH__`), and to 0 elsewhere. A build may define it itself, 1 for a
POSIX target that test misses or 0 to leave the descriptor calls out,
the same for the library and the programs that include the header.
[Windows](#windows) says what that means there.

## Windows

A front end on Windows reaches the agent over TLS, on any address, or
over plain TCP to an agent on the same machine at a loopback
`[frontend] listen`; the Unix socket is not offered there. Descriptors
are the caller's: it makes the Winsock socket, connects it, reads and
writes it (through its TLS, or with `recv` and `send` for plain TCP),
and moves the bytes with `mfe_conn_feed`, `mfe_conn_output` and
`mfe_conn_consumed`, as [TLS with OpenSSL](#tls-with-openssl) does.

What the library itself does and does not do there:

- `mfe_conn_read_fd` and `mfe_conn_write_fd` are POSIX calls on a POSIX
  descriptor (`read(2)`, `send(2)`, `write(2)`, `errno`), not Winsock
  calls on a `SOCKET`. With MSVC or MinGW, `MFE_HAVE_FD` is 0: they are
  neither declared nor defined, and the library includes no POSIX
  header, so it builds against the Windows headers as it is, with the
  same sources and flags as on POSIX. Under Cygwin or MSYS2 they are
  there, as on any POSIX system.
- Everything else (frames, the hello, requests, the decoder, the
  encoder, TinyCBOR) is ISO C99 with no I/O.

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
  made, a message sent and seen as `Changed`;
- the library built with `MFE_HAVE_FD` 0, with every source and a probe
  that fails if `mimidfe.h` declares the descriptor calls: with the
  build's compiler, the macros that say Unix undefined and
  `<sys/socket.h>` and `<unistd.h>` made an `#error`; and with
  `x86_64-w64-mingw32-gcc` and `i686-w64-mingw32-gcc` against the
  Windows headers, each skipped, and said so, when it is not on `PATH`
  (`tests/portability.rs`).

## Limitations

- A decoded frame costs about 48 octets per CBOR item, so a hostile 1 MiB
  frame of one-octet items holds about 48 MiB until it is refused or
  freed. Duplicate map keys are found by comparing each key with the
  ones before it, as the Rust decoder does, so a map of very many keys
  is slow to check.
- A refused value is kept to 128 octets in `mfe_decode_error`
  (`MFE_ERROR_VALUE_MAX`).
- `mfe_conn_hello` says version 1, and the connection speaks it with
  an agent of version 1, 2 or 3. `CredentialActive`, version 2's request
  (decision mimid-1wgh.382), can be built and is read by the decoder,
  but an agent refuses it on such a connection as `badMessage` and
  closes it: a C front end that keeps something per credential across
  connections has no way here to learn of a revocation made while it
  was away. A version 3 agent likewise refuses to send this v1
  connection a `consentRequested` outcome (decision mimid-1wgh.369).
- One `mfe_conn` belongs to one thread.
- No request has a typed builder beyond `Load`, `Subscribe` and `Ping`:
  the others are maps built with `mfe_put_*`, whose members the CDDL of
  §4.3 names, checked before they are sent.
- No TLS and no WebSocket: TLS is the caller's
  ([Connections](#connections)), and a C front end does not use the
  WebSocket.
- On Windows only the feed and output calls apply: the descriptor calls
  are not built there ([Windows](#windows)). The tests build the library
  for Windows only with a MinGW cross compiler on `PATH`, and never with
  MSVC; without one they build it as for a target without POSIX on
  Linux's own headers, which shows that no POSIX header is included and
  the descriptor calls are absent, not that the Windows headers
  accept the rest.
