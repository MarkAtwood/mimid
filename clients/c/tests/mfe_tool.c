/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The program crates/mimid-frontend-ctest runs to test libmimidfe. Every
 * command reads its input from stdin and writes lines to stdout; the
 * Rust tests write the same lines from the Rust decoder and compare.
 *
 *   limits                 every MFE_ limit, NAME=value
 *   decode agent|front     a frame body: its dump and its re-encoding,
 *                          or the refusal, as Rust's Debug writes it
 *   frames <chunk>         a byte stream fed <chunk> octets at a time
 *                          into the frame reader: each body, or the error
 *   build <case>           a request built with the library, framed
 *   ulid <ms> <hex20>      a key
 *   conn                   a scripted conversation (see cmd_conn below)
 *   send-bad-t             mfe_conn_send of a request whose "t" is no text
 *   batch                  many bodies, each decoded as decode does
 *   history                many Answer bodies as batch takes them, each
 *                          result read with mfe_history_page
 *
 * Not part of the library: it prints secrets (a hello's credential is in
 * its dump), which is what a test of the bytes needs.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mimidfe.h"

static uint8_t *read_all(size_t *len)
{
    size_t cap = 4096, n = 0, got;
    uint8_t *buf = malloc(cap);
    if (!buf)
        exit(3);
    while ((got = fread(buf + n, 1, cap - n, stdin)) > 0) {
        n += got;
        if (n == cap) {
            uint8_t *b;
            cap *= 2;
            b = realloc(buf, cap);
            if (!b)
                exit(3);
            buf = b;
        }
    }
    *len = n;
    return buf;
}

static void hex(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        printf("%02x", p[i]);
}

/* Text as the dump writes it: printable ASCII but '"' and '\\' as it is,
 * every other octet as \xHH. */
static void quoted(const uint8_t *p, size_t n)
{
    size_t i;
    putchar('"');
    for (i = 0; i < n; i++) {
        if (p[i] >= 0x20 && p[i] < 0x7f && p[i] != '"' && p[i] != '\\')
            putchar(p[i]);
        else
            printf("\\x%02x", p[i]);
    }
    putchar('"');
}

static void diag(const mfe_value *v)
{
    const mfe_value *c;
    switch (v->type) {
    case MFE_UINT: printf("%llu", (unsigned long long)v->n); break;
    case MFE_NINT: printf("-1-%llu", (unsigned long long)v->n); break;
    case MFE_BYTES: printf("h'"); hex(v->bytes, (size_t)v->n); printf("'"); break;
    case MFE_TEXT: quoted(v->bytes, (size_t)v->n); break;
    case MFE_ARRAY:
        putchar('[');
        for (c = v->first; c; c = c->next) {
            diag(c);
            if (c->next)
                printf(", ");
        }
        putchar(']');
        break;
    case MFE_MAP:
        putchar('{');
        for (c = v->first; c; c = c->next->next) {
            diag(c);
            printf(": ");
            diag(c->next);
            if (c->next->next)
                printf(", ");
        }
        putchar('}');
        break;
    case MFE_BOOL: printf(v->n ? "true" : "false"); break;
    case MFE_NULL: printf("null"); break;
    }
}

static const char *type_name(mfe_msg_type t)
{
    switch (t) {
    case MFE_MSG_AGENT_HELLO: return "AgentHello";
    case MFE_MSG_RECORDS: return "Records";
    case MFE_MSG_LOADED: return "Loaded";
    case MFE_MSG_CHANGED: return "Changed";
    case MFE_MSG_TOO_OLD: return "TooOld";
    case MFE_MSG_ANSWER: return "Answer";
    case MFE_MSG_ERROR: return "Error";
    case MFE_MSG_CREDENTIAL_REVOKED: return "CredentialRevoked";
    case MFE_MSG_FRONT_END_HELLO: return "FrontEndHello";
    case MFE_MSG_REQUEST: return "Request";
    case MFE_MSG_NONE: break;
    }
    return "?";
}

/* `stub <type> key "<key>" size <n> room "<room>"|none`, read through
 * mfe_stub_entry; false if `v` is no stub. */
static bool dump_stub(const mfe_value *v)
{
    mfe_record_stub s;
    if (!mfe_stub_entry(v, &s))
        return false;
    printf("stub %s key ", mfe_record_type_name(s.type));
    quoted(s.key->bytes, (size_t)s.key->n);
    printf(" size %llu room ", (unsigned long long)s.size);
    if (s.room)
        quoted(s.room->bytes, (size_t)s.room->n);
    else
        printf("none");
    printf("\n");
    return true;
}

static void dump(const mfe_message *m)
{
    const mfe_value *c;
    printf("type %s\n", type_name(m->type));
    if (m->has_id)
        printf("id %llu\n", (unsigned long long)m->id);
    switch (m->type) {
    case MFE_MSG_AGENT_HELLO:
        printf("v %llu\nboot ", (unsigned long long)m->v);
        hex(m->boot, MFE_BOOT_LEN);
        printf("\nuser ");
        quoted(m->user->bytes, (size_t)m->user->n);
        printf("\n");
        break;
    case MFE_MSG_RECORDS:
        printf("records %llu\n", (unsigned long long)m->records->n);
        for (c = m->records->first; c; c = c->next) {
            mfe_record_type t;
            const mfe_value *image;
            if (!mfe_record_entry(c, &t, &image)) {
                if (!dump_stub(c))
                    printf("record ?\n");
                continue;
            }
            printf("record %s ", mfe_record_type_name(t));
            diag(image);
            printf("\n");
        }
        break;
    case MFE_MSG_LOADED:
        printf("seq %llu\n", (unsigned long long)m->seq);
        break;
    case MFE_MSG_CHANGED:
        printf("seq %llu\nchange %s\n", (unsigned long long)m->seq,
               mfe_change_name(m->change));
        if (m->key) {
            printf("key ");
            quoted(m->key->bytes, (size_t)m->key->n);
            printf("\n");
        }
        printf("record ");
        if (m->record)
            diag(m->record);
        else
            printf("none");
        printf("\n");
        if (!m->stub)
            printf("stub none\n");
        else if (!dump_stub(m->stub))
            printf("stub ?\n");
        break;
    case MFE_MSG_ANSWER:
        printf("result ");
        if (m->result)
            diag(m->result);
        else
            printf("none");
        printf("\n");
        break;
    case MFE_MSG_ERROR:
        printf("code %s\ntext ", mfe_error_code_name(m->code));
        if (m->text)
            quoted(m->text->bytes, (size_t)m->text->n);
        else
            printf("none");
        printf("\n");
        if (m->capability) {
            printf("capability ");
            quoted(m->capability->bytes, (size_t)m->capability->n);
            printf("\n");
        }
        if (m->hub)
            printf("hub\n");
        break;
    case MFE_MSG_CREDENTIAL_REVOKED:
        printf("credential %lld\n", (long long)m->credential);
        break;
    case MFE_MSG_FRONT_END_HELLO:
        printf("v %llu\n", (unsigned long long)m->v);
        break;
    case MFE_MSG_REQUEST:
        printf("op %s\n", mfe_op_name(m->op));
        break;
    default:
        break;
    }
    printf("extra %llu\nvalue ", (unsigned long long)m->extra);
    diag(m->map);
    printf("\n");
}

static void print_error(const mfe_decode_error *e)
{
    char buf[512];
    mfe_decode_error_format(e, buf, sizeof buf);
    printf("error %s\n", buf);
    if (e->has_id)
        printf("id %llu\n", (unsigned long long)e->id);
    else
        printf("id none\n");
}

static int cmd_decode(const char *which)
{
    size_t len, n;
    uint8_t *body = read_all(&len), *again;
    mfe_message *m;
    mfe_decode_error e;
    int rc = strcmp(which, "agent") == 0 ? mfe_decode_agent(body, len, &m, &e)
                                         : mfe_decode_front_end(body, len, &m, &e);
    free(body);
    if (rc == MFE_EPROTO) {
        print_error(&e);
        return 0;
    }
    if (rc != MFE_OK) {
        printf("failed %s\n", mfe_strerror(rc));
        return 1;
    }
    dump(m);
    if (mfe_encode(m->map, &again, &n) != MFE_OK) {
        mfe_message_free(m);
        return 1;
    }
    printf("reencoded ");
    hex(again, n);
    printf("\n");
    free(again);
    mfe_message_free(m);
    return 0;
}

/* Many bodies at once, each a direction octet ('a' agent, 'f' front
 * end), a 4-octet big-endian length and the body; each answered as
 * decode answers it, then a line "end". */
static int cmd_batch(void)
{
    size_t len, at = 0;
    uint8_t *in = read_all(&len);
    while (at < len) {
        size_t n;
        uint8_t *again;
        mfe_message *m;
        mfe_decode_error e;
        int agent, rc;
        if (len - at < 5)
            return 1;
        agent = in[at] == 'a';
        n = ((size_t)in[at + 1] << 24) | ((size_t)in[at + 2] << 16) |
            ((size_t)in[at + 3] << 8) | (size_t)in[at + 4];
        at += 5;
        if (n > len - at)
            return 1;
        rc = agent ? mfe_decode_agent(in + at, n, &m, &e)
                   : mfe_decode_front_end(in + at, n, &m, &e);
        at += n;
        if (rc == MFE_EPROTO) {
            print_error(&e);
        } else if (rc != MFE_OK) {
            printf("failed %s\n", mfe_strerror(rc));
        } else {
            dump(m);
            if (mfe_encode(m->map, &again, &n) != MFE_OK)
                return 1;
            printf("reencoded ");
            hex(again, n);
            printf("\n");
            free(again);
            mfe_message_free(m);
        }
        printf("end\n");
    }
    free(in);
    return 0;
}

/* Each body (batch's input) an Answer to History: its result read with
 * mfe_history_page, each message as an image or, through mfe_stub_entry,
 * a stub; or the refusal; then a line "end". */
static void history_one(const uint8_t *body, size_t n)
{
    mfe_message *m;
    mfe_decode_error e;
    const mfe_value *messages, *c;
    bool more;
    int rc = mfe_decode_agent(body, n, &m, &e);
    if (rc == MFE_EPROTO) {
        print_error(&e);
        return;
    }
    if (rc != MFE_OK) {
        printf("failed %s\n", mfe_strerror(rc));
        return;
    }
    if (m->type != MFE_MSG_ANSWER || !m->result) {
        printf("not an Answer with a result\n");
        mfe_message_free(m);
        return;
    }
    rc = mfe_history_page(m->result, &messages, &more, &e);
    /* Twice: reading a result leaves it as it was. */
    if (rc == MFE_OK)
        rc = mfe_history_page(m->result, &messages, &more, &e);
    if (rc == MFE_EPROTO) {
        print_error(&e);
    } else if (rc != MFE_OK) {
        printf("failed %s\n", mfe_strerror(rc));
    } else {
        printf("messages %llu\n", (unsigned long long)messages->n);
        for (c = messages->first; c; c = c->next) {
            if (dump_stub(c))
                continue;
            printf("message ");
            diag(c);
            printf("\n");
        }
        printf("more %s\n", more ? "true" : "false");
    }
    mfe_message_free(m);
}

static int cmd_history(void)
{
    size_t len, at = 0;
    uint8_t *in = read_all(&len);
    while (at < len) {
        size_t n;
        if (len - at < 5)
            return 1;
        n = ((size_t)in[at + 1] << 24) | ((size_t)in[at + 2] << 16) |
            ((size_t)in[at + 3] << 8) | (size_t)in[at + 4];
        at += 5;
        if (n > len - at)
            return 1;
        history_one(in + at, n);
        at += n;
        printf("end\n");
    }
    free(in);
    return 0;
}

static int cmd_frames(size_t chunk)
{
    size_t len, at = 0;
    uint8_t *stream = read_all(&len);
    mfe_frames r;
    bool failed = false;
    mfe_frames_init(&r);
    while (!failed) {
        size_t n = len - at < chunk ? len - at : chunk;
        uint8_t *body;
        size_t blen;
        mfe_decode_error e;
        int rc;
        if (mfe_frames_push(&r, stream + at, n) != MFE_OK)
            return 1;
        at += n;
        while ((rc = mfe_frames_next(&r, &body, &blen, &e)) == 1) {
            printf("frame ");
            hex(body, blen);
            printf("\n");
            free(body);
        }
        if (rc == MFE_EPROTO) {
            print_error(&e);
            /* Failed for good: the same error, and nothing held. */
            if (mfe_frames_push(&r, (const uint8_t *)"x", 1) != MFE_OK ||
                mfe_frames_next(&r, &body, &blen, &e) != MFE_EPROTO)
                printf("not sticky\n");
            failed = true;
        } else if (rc != 0) {
            return 1;
        }
        if (at == len)
            break;
    }
    printf("buffered %llu\nwanted %llu\n", (unsigned long long)mfe_frames_buffered(&r),
           (unsigned long long)mfe_frames_wanted(&r));
    mfe_frames_clear(&r);
    free(stream);
    return 0;
}

static mfe_value *string_list(const char *const *items)
{
    mfe_value *a = mfe_array_new();
    for (; a && *items; items++) {
        if (mfe_push_textz(a, *items) != MFE_OK) {
            mfe_value_free(a);
            return NULL;
        }
    }
    return a;
}

#define CHECK(x)                                                               \
    do {                                                                       \
        if ((x) != MFE_OK) {                                                   \
            fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #x);     \
            exit(2);                                                           \
        }                                                                      \
    } while (0)

/* A request of each kind the tests compare with a hand-encoded fixture.
 * Members are put in no particular order: the writer sorts them. */
static mfe_value *build(const char *name, uint64_t *id)
{
    mfe_value *r = NULL;
    if (strcmp(name, "load") == 0) {
        r = mfe_request_new(MFE_OP_LOAD);
        *id = 1;
    } else if (strcmp(name, "subscribe") == 0) {
        r = mfe_request_new(MFE_OP_SUBSCRIBE);
        CHECK(mfe_put_uint(r, "from", 300));
        *id = 2;
    } else if (strcmp(name, "ping") == 0) {
        r = mfe_request_new(MFE_OP_PING);
        *id = 14;
    } else if (strcmp(name, "history") == 0) {
        r = mfe_request_new(MFE_OP_HISTORY);
        CHECK(mfe_put_textz(r, "direction", "before"));
        CHECK(mfe_put_textz(r, "message", "M1"));
        CHECK(mfe_put_uint(r, "limit", 50));
        CHECK(mfe_put_textz(r, "room", "R1"));
        *id = 9;
    } else if (strcmp(name, "change-members") == 0) {
        static const char *const invite[] = {"mimi://a/u/b", NULL};
        mfe_value *role = mfe_map_new(), *roles = mfe_array_new();
        r = mfe_request_new(MFE_OP_CHANGE_MEMBERS);
        CHECK(mfe_put_value(r, "invite", string_list(invite)));
        CHECK(mfe_put_textz(role, "user", "mimi://a/u/c"));
        CHECK(mfe_put_textz(role, "role", "admin"));
        CHECK(mfe_push_value(roles, role));
        CHECK(mfe_put_value(r, "roles", roles));
        CHECK(mfe_put_bool(r, "leave", false));
        CHECK(mfe_put_textz(r, "room", "R1"));
        *id = 8;
    } else if (strcmp(name, "send") == 0) {
        mfe_value *file = mfe_map_new(), *files = mfe_array_new(),
                  *expiry = mfe_map_new();
        r = mfe_request_new(MFE_OP_SEND);
        CHECK(mfe_put_bool(expiry, "burnOnRead", true));
        CHECK(mfe_put_value(r, "expiry", expiry));
        CHECK(mfe_put_null(r, "topic"));
        CHECK(mfe_put_textz(file, "mediaType", "text/plain"));
        CHECK(mfe_put_textz(file, "fileName", ""));
        CHECK(mfe_put_textz(file, "blobId", "B1"));
        CHECK(mfe_push_value(files, file));
        CHECK(mfe_put_value(r, "files", files));
        CHECK(mfe_put_textz(r, "text", "hi"));
        CHECK(mfe_put_textz(r, "room", "R1"));
        CHECK(mfe_put_textz(r, "key", "K1"));
        *id = 7;
    } else if (strcmp(name, "login") == 0) {
        r = mfe_request_new(MFE_OP_LOGIN);
        CHECK(mfe_put_textz(r, "source", "127.0.0.1:6667"));
        CHECK(mfe_put_bytes(r, "secret", (const uint8_t *)"abcd-efgh", 9));
        *id = 11;
    } else if (strcmp(name, "scram-start") == 0) {
        r = mfe_request_new(MFE_OP_SCRAM_START);
        CHECK(mfe_put_bytes(r, "clientFirst", (const uint8_t *)"n,,n=u,r=abc", 12));
        *id = 12;
    } else if (strcmp(name, "report") == 0) {
        static const char *const messages[] = {"M1", NULL};
        r = mfe_request_new(MFE_OP_REPORT);
        CHECK(mfe_put_value(r, "messages", string_list(messages)));
        CHECK(mfe_put_uint(r, "reason", 2));
        CHECK(mfe_put_textz(r, "note", ""));
        *id = 13;
    } else if (strcmp(name, "blob-put") == 0) {
        static const uint8_t data[] = {0, 1, 2};
        r = mfe_request_new(MFE_OP_BLOB_PUT);
        CHECK(mfe_put_bool(r, "last", true));
        CHECK(mfe_put_bytes(r, "data", data, sizeof data));
        *id = 10;
    } else if (strcmp(name, "service-hostile-text") == 0) {
        /* "a", NUL, U+202E, U+200B: carried as they are. */
        static const char text[] = "a\0\xe2\x80\xae\xe2\x80\x8b";
        r = mfe_request_new(MFE_OP_SERVICE);
        CHECK(mfe_put_text(r, "text", text, sizeof text - 1));
        *id = 15;
    } else if (strcmp(name, "create-room-access") == 0) {
        r = mfe_request_new(MFE_OP_CREATE_ROOM);
        CHECK(mfe_put_bool(r, "discoverable", true));
        CHECK(mfe_put_bool(r, "openJoin", true));
        CHECK(mfe_put_value(r, "invite", mfe_array_new()));
        CHECK(mfe_put_textz(r, "name", "club"));
        CHECK(mfe_put_textz(r, "key", "R5"));
        *id = 20;
    } else if (strcmp(name, "lookup-room") == 0) {
        r = mfe_request_new(MFE_OP_LOOKUP_ROOM);
        CHECK(mfe_put_bool(r, "again", true));
        CHECK(mfe_put_textz(r, "uri", "mimi://b.example/r/club"));
        *id = 21;
    } else if (strcmp(name, "join-catalogue-room") == 0) {
        r = mfe_request_new(MFE_OP_JOIN_CATALOGUE_ROOM);
        CHECK(mfe_put_textz(r, "uri", "mimi://b.example/r/club"));
        *id = 22;
    } else if (strcmp(name, "forget-catalogue-room") == 0) {
        r = mfe_request_new(MFE_OP_FORGET_CATALOGUE_ROOM);
        CHECK(mfe_put_textz(r, "uri", "mimi://b.example/r/club"));
        *id = 23;
    } else if (strcmp(name, "set-room-access") == 0) {
        r = mfe_request_new(MFE_OP_SET_ROOM_ACCESS);
        CHECK(mfe_put_bool(r, "discoverable", false));
        CHECK(mfe_put_textz(r, "room", "R5"));
        *id = 24;
    } else if (strcmp(name, "create-room") == 0) {
        static const char *const invite[] = {"mimi://a/u/b", "mimi://a/u/c", NULL};
        r = mfe_request_new(MFE_OP_CREATE_ROOM);
        CHECK(mfe_put_value(r, "invite", string_list(invite)));
        CHECK(mfe_put_textz(r, "name", "lobby"));
        CHECK(mfe_put_textz(r, "key", "R1"));
        *id = 20;
    } else if (strcmp(name, "open-direct") == 0) {
        r = mfe_request_new(MFE_OP_OPEN_DIRECT);
        CHECK(mfe_put_textz(r, "user", "mimi://a/u/b"));
        CHECK(mfe_put_textz(r, "key", "R2"));
        *id = 21;
    } else if (strcmp(name, "edit") == 0) {
        r = mfe_request_new(MFE_OP_EDIT);
        CHECK(mfe_put_textz(r, "bodyType", "text/markdown"));
        CHECK(mfe_put_textz(r, "text", "*hi*"));
        CHECK(mfe_put_textz(r, "message", "M1"));
        *id = 22;
    } else if (strcmp(name, "react") == 0) {
        static const uint8_t version[] = {0xab, 0xcd};
        r = mfe_request_new(MFE_OP_REACT);
        CHECK(mfe_put_textz(r, "reaction", "\xf0\x9f\x91\x8d"));
        CHECK(mfe_put_bytes(r, "version", version, sizeof version));
        CHECK(mfe_put_textz(r, "message", "M1"));
        CHECK(mfe_put_textz(r, "key", "K2"));
        *id = 23;
    } else if (strcmp(name, "mark-read") == 0) {
        r = mfe_request_new(MFE_OP_MARK_READ);
        CHECK(mfe_put_uint(r, "at", UINT64_C(1733300000000)));
        CHECK(mfe_put_textz(r, "message", "M1"));
        *id = 24;
    } else if (strcmp(name, "set-read-position") == 0) {
        r = mfe_request_new(MFE_OP_SET_READ_POSITION);
        CHECK(mfe_put_textz(r, "message", "M1"));
        CHECK(mfe_put_textz(r, "room", "R1"));
        CHECK(mfe_put_textz(r, "key", "P1"));
        *id = 25;
    } else if (strcmp(name, "scram-finish") == 0) {
        r = mfe_request_new(MFE_OP_SCRAM_FINISH);
        CHECK(mfe_put_bytes(r, "clientFinal", (const uint8_t *)"c=biws,r=abc,p=AA==", 19));
        CHECK(mfe_put_uint(r, "session", 3));
        *id = 26;
    } else if (strcmp(name, "blob-get") == 0) {
        r = mfe_request_new(MFE_OP_BLOB_GET);
        CHECK(mfe_put_uint(r, "offset", 262144));
        CHECK(mfe_put_textz(r, "blobId", "B1"));
        *id = 27;
    }
    return r;
}

static int cmd_build(const char *name)
{
    uint8_t *frame;
    size_t len;
    uint64_t id = 0;
    mfe_decode_error e;
    if (strcmp(name, "front-end-hello") == 0) {
        /* Through a connection: its first output is the hello. */
        mfe_conn *c = mfe_conn_new();
        const uint8_t *out;
        CHECK(mfe_conn_hello(c, "irc", "irc-1", (const uint8_t *)"token", 5, &e));
        len = mfe_conn_output(c, &out);
        printf("frame ");
        hex(out, len);
        printf("\n");
        mfe_conn_free(c);
        return 0;
    } else {
        mfe_value *r = build(name, &id);
        int rc;
        if (!r) {
            printf("unknown case %s\n", name);
            return 1;
        }
        rc = mfe_request_frame(r, id, &frame, &len, &e);
        mfe_value_free(r);
        if (rc != MFE_OK) {
            print_error(&e);
            return 1;
        }
    }
    printf("frame ");
    hex(frame, len);
    printf("\n");
    free(frame);
    return 0;
}

static int cmd_limits(void)
{
    printf("VERSION=%u\n", MFE_VERSION);
    printf("OLDEST_VERSION=%u\n", MFE_OLDEST_VERSION);
    printf("FRAME_PREFIX_LEN=%u\n", MFE_FRAME_PREFIX_LEN);
    printf("MAX_FRAME_LEN=%u\n", MFE_MAX_FRAME_LEN);
    printf("BLOB_CHUNK_LEN=%u\n", MFE_BLOB_CHUNK_LEN);
    printf("BOOT_LEN=%u\n", MFE_BOOT_LEN);
    printf("MAX_INSTANCE_LEN=%u\n", MFE_MAX_INSTANCE_LEN);
    printf("MAX_FRONT_END_LEN=%u\n", MFE_MAX_FRONT_END_LEN);
    printf("MAX_SECRET_LEN=%u\n", MFE_MAX_SECRET_LEN);
    printf("MAX_SCRAM_LEN=%u\n", MFE_MAX_SCRAM_LEN);
    printf("MAX_KEY_LEN=%u\n", MFE_MAX_KEY_LEN);
    printf("MAX_LIST_LEN=%u\n", MFE_MAX_LIST_LEN);
    printf("MAX_CAPABILITY_LEN=%u\n", MFE_MAX_CAPABILITY_LEN);
    printf("MAX_DEPTH=%u\n", MFE_MAX_DEPTH);
    printf("MAX_RECORD_DEPTH=%u\n", MFE_MAX_RECORD_DEPTH);
    printf("MAX_OUTSTANDING=%u\n", MFE_MAX_OUTSTANDING);
    printf("MAX_CONNECTIONS=%u\n", MFE_MAX_CONNECTIONS);
    printf("HELLO_TIMEOUT_S=%u\n", MFE_HELLO_TIMEOUT_S);
    printf("MAX_SCRAM_SESSIONS=%u\n", MFE_MAX_SCRAM_SESSIONS);
    printf("SCRAM_SESSION_LIFETIME_S=%u\n", MFE_SCRAM_SESSION_LIFETIME_S);
    printf("SOCKET_NAME=%s\n", MFE_SOCKET_NAME);
    return 0;
}

static int cmd_ulid(const char *ms, const char *rand_hex)
{
    uint8_t random[10];
    char out[27];
    size_t i;
    if (strlen(rand_hex) != 20)
        return 1;
    for (i = 0; i < 10; i++) {
        unsigned int b;
        if (sscanf(rand_hex + 2 * i, "%2x", &b) != 1)
            return 1;
        random[i] = (uint8_t)b;
    }
    mfe_ulid(strtoull(ms, NULL, 10), random, out);
    printf("%s\n", out);
    return 0;
}

/*
 * A conversation with no socket: the hello and three requests (Load,
 * Subscribe from 0, Ping) are queued and their bytes printed; the agent's
 * frames are read from stdin and fed one octet at a time, and each
 * message is printed with the request it was matched to, until the end
 * of the input or an error.
 */
static int cmd_conn(void)
{
    size_t len, i, n;
    uint8_t *in = read_all(&len);
    const uint8_t *out;
    mfe_conn *c = mfe_conn_new();
    mfe_decode_error e;
    uint64_t id;
    int rc;
    static int tag_load, tag_sub, tag_ping;

    CHECK(mfe_conn_hello(c, "test", "one", (const uint8_t *)"tok", 3, &e));
    CHECK(mfe_conn_load(c, &tag_load, &id));
    CHECK(mfe_conn_subscribe(c, 0, &tag_sub, &id));
    CHECK(mfe_conn_ping(c, &tag_ping, &id));
    n = mfe_conn_output(c, &out);
    printf("output ");
    hex(out, n);
    printf("\noutstanding %llu\n", (unsigned long long)mfe_conn_outstanding(c));
    mfe_conn_consumed(c, n);
    if (mfe_conn_want_write(c))
        printf("output left\n");
    for (i = 0; i < len; i++) {
        mfe_message *m;
        CHECK(mfe_conn_feed(c, in + i, 1));
        while ((rc = mfe_conn_next(c, &m, &e)) == 1) {
            const char *tag = m->request_data == &tag_load   ? "load"
                              : m->request_data == &tag_sub  ? "subscribe"
                              : m->request_data == &tag_ping ? "ping"
                                                             : "none";
            printf("message %s", type_name(m->type));
            if (m->has_id)
                printf(" id %llu", (unsigned long long)m->id);
            printf(" request %s data %s outstanding %llu\n",
                   m->request_op ? mfe_op_name(m->request_op) : "none", tag,
                   (unsigned long long)mfe_conn_outstanding(c));
            if (m->type == MFE_MSG_AGENT_HELLO) {
                printf("user %s boot ", mfe_conn_user(c));
                hex(mfe_conn_boot(c), MFE_BOOT_LEN);
                printf("\n");
            }
            mfe_message_free(m);
        }
        if (rc < 0) {
            print_error(&e);
            break;
        }
    }
    mfe_conn_free(c);
    free(in);
    return 0;
}

/* mfe_conn_send of a request whose "t" is an unsigned integer, not
 * text: refused with MFE_EINVAL, nothing queued (bead mimid-hehk.205). */
static int cmd_send_bad_t(void)
{
    mfe_conn *c = mfe_conn_new();
    mfe_value *r = mfe_map_new();
    mfe_decode_error e;
    uint64_t id = 0;
    int rc;

    if (!c || !r)
        exit(2);
    CHECK(mfe_conn_hello(c, "test", "one", (const uint8_t *)"tok", 3, &e));
    CHECK(mfe_put_uint(r, "t", 5));
    rc = mfe_conn_send(c, r, NULL, &id, &e);
    printf("send %d outstanding %llu\n", rc,
           (unsigned long long)mfe_conn_outstanding(c));
    mfe_conn_free(c);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "limits") == 0)
        return cmd_limits();
    if (argc >= 3 && strcmp(argv[1], "decode") == 0)
        return cmd_decode(argv[2]);
    if (argc >= 3 && strcmp(argv[1], "frames") == 0)
        return cmd_frames((size_t)strtoull(argv[2], NULL, 10));
    if (argc >= 3 && strcmp(argv[1], "build") == 0)
        return cmd_build(argv[2]);
    if (argc >= 4 && strcmp(argv[1], "ulid") == 0)
        return cmd_ulid(argv[2], argv[3]);
    if (argc >= 2 && strcmp(argv[1], "conn") == 0)
        return cmd_conn();
    if (argc >= 2 && strcmp(argv[1], "send-bad-t") == 0)
        return cmd_send_bad_t();
    if (argc >= 2 && strcmp(argv[1], "batch") == 0)
        return cmd_batch();
    if (argc >= 2 && strcmp(argv[1], "history") == 0)
        return cmd_history();
    fprintf(stderr, "usage: mfe-tool limits|decode|frames|build|ulid|conn|send-bad-t|batch|history\n");
    return 2;
}
