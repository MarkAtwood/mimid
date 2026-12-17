/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Frames (crates/mimid-frontend/src/frame.rs) and the connection: the
 * hello, request ids and the matching of answers to them, and the two
 * calls that touch the caller's descriptor, each once, which are built
 * only where MFE_HAVE_FD is 1 (mimidfe.h): no POSIX header is included
 * elsewhere, so the file builds against the Windows headers.
 */
#if !defined(_POSIX_C_SOURCE) || _POSIX_C_SOURCE < 200809L
#undef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdlib.h>
#include <string.h>

#include "internal.h"

#if MFE_HAVE_FD
#include <errno.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

int mfe_checked_frame(const mfe_value *map, mfe_msg_type want, uint8_t **frame,
                      size_t *len, mfe_decode_error *err);

/* ---- Frames ----------------------------------------------------------- */

void mfe_frames_init(mfe_frames *r)
{
    memset(r, 0, sizeof *r);
}

void mfe_frames_clear(mfe_frames *r)
{
    free(r->buf);
    mfe_frames_init(r);
}

static int reserve(uint8_t **buf, size_t *cap, size_t need)
{
    size_t cap2;
    uint8_t *b;
    if (need <= *cap)
        return MFE_OK;
    cap2 = *cap ? *cap : 256;
    while (cap2 < need) {
        if (cap2 > SIZE_MAX / 2) {
            cap2 = need;
            break;
        }
        cap2 *= 2;
    }
    b = malloc(cap2);
    if (!b)
        return MFE_ENOMEM;
    if (*buf) {
        /* realloc could leave the credential's copy in the old block. */
        memcpy(b, *buf, *cap);
        mfe_zero(*buf, *cap);
        free(*buf);
    }
    *buf = b;
    *cap = cap2;
    return MFE_OK;
}

int mfe_frames_push(mfe_frames *r, const uint8_t *bytes, size_t len)
{
    int rc;
    if (r->failed || len == 0)
        return MFE_OK;
    if (!bytes || len > SIZE_MAX - r->len)
        return MFE_EINVAL;
    if ((rc = reserve(&r->buf, &r->cap, r->len + len)) != MFE_OK)
        return rc;
    memcpy(r->buf + r->len, bytes, len);
    r->len += len;
    return MFE_OK;
}

size_t mfe_frames_wanted(const mfe_frames *r)
{
    size_t need = r->have_want ? r->want : MFE_FRAME_PREFIX_LEN;
    size_t left = need > r->len ? need - r->len : 0;
    return left ? left : 1;
}

size_t mfe_frames_buffered(const mfe_frames *r)
{
    return r->len;
}

static void consume(uint8_t *buf, size_t *len, size_t n)
{
    memmove(buf, buf + n, *len - n);
    *len -= n;
}

int mfe_frames_next(mfe_frames *r, uint8_t **body, size_t *len, mfe_decode_error *err)
{
    if (err)
        memset(err, 0, sizeof *err);
    *body = NULL;
    *len = 0;
    if (r->failed) {
        if (err)
            *err = r->error;
        return MFE_EPROTO;
    }
    if (!r->have_want) {
        uint32_t declared;
        if (r->len < MFE_FRAME_PREFIX_LEN)
            return 0;
        declared = ((uint32_t)r->buf[0] << 24) | ((uint32_t)r->buf[1] << 16) |
                   ((uint32_t)r->buf[2] << 8) | (uint32_t)r->buf[3];
        if (declared == 0 || declared > MFE_MAX_FRAME_LEN) {
            /* Refused on the four octets, holding none of the body, and
             * for good: no frame boundary is left to trust. */
            memset(&r->error, 0, sizeof r->error);
            mfe_err_set(&r->error, declared ? MFE_E_FRAME_TOO_LARGE : MFE_E_FRAME_EMPTY,
                        NULL, declared);
            r->failed = true;
            free(r->buf);
            r->buf = NULL;
            r->len = r->cap = 0;
            if (err)
                *err = r->error;
            return MFE_EPROTO;
        }
        consume(r->buf, &r->len, MFE_FRAME_PREFIX_LEN);
        r->want = declared;
        r->have_want = true;
    }
    if (r->len < r->want)
        return 0;
    *body = malloc(r->want);
    if (!*body)
        return MFE_ENOMEM;
    memcpy(*body, r->buf, r->want);
    *len = r->want;
    consume(r->buf, &r->len, r->want);
    r->have_want = false;
    r->want = 0;
    return 1;
}

/* ---- The connection --------------------------------------------------- */

typedef struct slot {
    bool used;
    uint64_t id;
    mfe_op op;
    void *data;
} slot;

typedef enum state {
    ST_NEW = 0,      /* no hello sent */
    ST_HELLO_SENT,   /* waiting for AgentHello */
    ST_READY,        /* AgentHello received */
    ST_REFUSED,      /* the hello was answered Error */
    ST_FAILED        /* a protocol error: unusable */
} state;

struct mfe_conn {
    state st;
    mfe_frames in;
    uint8_t *out;
    size_t out_len, out_cap;
    uint64_t next_id;
    slot slots[MFE_MAX_OUTSTANDING];
    bool subscribed;
    uint64_t subscription;
    uint8_t boot[MFE_BOOT_LEN];
    char *user;
};

mfe_conn *mfe_conn_new(void)
{
    mfe_conn *c = calloc(1, sizeof *c);
    if (c) {
        mfe_frames_init(&c->in);
        c->next_id = 1;
    }
    return c;
}

void mfe_conn_free(mfe_conn *c)
{
    if (!c)
        return;
    mfe_frames_clear(&c->in);
    if (c->out) {
        mfe_zero(c->out, c->out_cap);
        free(c->out);
    }
    free(c->user);
    free(c);
}

static int queue(mfe_conn *c, uint8_t *frame, size_t len)
{
    int rc = reserve(&c->out, &c->out_cap, c->out_len + len);
    if (rc == MFE_OK) {
        memcpy(c->out + c->out_len, frame, len);
        c->out_len += len;
    }
    mfe_zero(frame, len);
    free(frame);
    return rc;
}

int mfe_conn_hello(mfe_conn *c, const char *front_end, const char *instance,
                   const uint8_t *credential, size_t credential_len,
                   mfe_decode_error *err)
{
    mfe_value *map;
    uint8_t *frame;
    size_t len;
    int rc;

    if (err)
        memset(err, 0, sizeof *err);
    if (!c || !front_end || !instance || (credential_len && !credential))
        return MFE_EINVAL;
    if (c->st != ST_NEW)
        return MFE_ESTATE;
    map = mfe_map_new();
    if (!map)
        return MFE_ENOMEM;
    if ((rc = mfe_put_textz(map, "t", "FrontEndHello")) != MFE_OK ||
        (rc = mfe_put_uint(map, "v", MFE_OLDEST_VERSION)) != MFE_OK ||
        (rc = mfe_put_textz(map, "frontEnd", front_end)) != MFE_OK ||
        (rc = mfe_put_textz(map, "instance", instance)) != MFE_OK ||
        (rc = mfe_put_bytes(map, "credential", credential, credential_len)) != MFE_OK) {
        mfe_value_free(map);
        return rc;
    }
    rc = mfe_checked_frame(map, MFE_MSG_FRONT_END_HELLO, &frame, &len, err);
    mfe_value_free(map);
    if (rc != MFE_OK)
        return rc;
    if ((rc = queue(c, frame, len)) != MFE_OK)
        return rc;
    c->st = ST_HELLO_SENT;
    return MFE_OK;
}

static slot *find(mfe_conn *c, uint64_t id)
{
    size_t i;
    for (i = 0; i < MFE_MAX_OUTSTANDING; i++) {
        if (c->slots[i].used && c->slots[i].id == id)
            return &c->slots[i];
    }
    return NULL;
}

size_t mfe_conn_outstanding(const mfe_conn *c)
{
    size_t i, n = 0;
    for (i = 0; i < MFE_MAX_OUTSTANDING; i++)
        n += c->slots[i].used;
    return n;
}

int mfe_conn_send(mfe_conn *c, mfe_value *request, void *data, uint64_t *id,
                  mfe_decode_error *err)
{
    slot *free_slot = NULL;
    uint8_t *frame;
    size_t len, i;
    uint64_t chosen;
    const mfe_value *t;
    int rc;

    if (err)
        memset(err, 0, sizeof *err);
    if (!c || !request) {
        mfe_value_free(request);
        return MFE_EINVAL;
    }
    if (c->st != ST_HELLO_SENT && c->st != ST_READY) {
        mfe_value_free(request);
        return MFE_ESTATE;
    }
    for (i = 0; i < MFE_MAX_OUTSTANDING; i++) {
        if (!c->slots[i].used) {
            free_slot = &c->slots[i];
            break;
        }
    }
    if (!free_slot) {
        mfe_value_free(request);
        return MFE_EBUSY;
    }
    /* The next id no outstanding request has, and not the subscription's,
     * which a TooOld may still name. */
    chosen = c->next_id;
    while (chosen == 0 || find(c, chosen) || (c->subscribed && chosen == c->subscription))
        chosen++;
    rc = mfe_request_frame(request, chosen, &frame, &len, err);
    if (rc != MFE_OK) {
        mfe_value_free(request);
        return rc;
    }
    /* The decoder took "t" as text naming a request (bead
     * mimid-hehk.205: for an integer n is the value and bytes NULL). */
    t = mfe_get(request, "t");
    free_slot->op = MFE_OP_NONE;
    if (t && t->type == MFE_TEXT) {
        char name[32];
        if (t->n < sizeof name) {
            memcpy(name, t->bytes, (size_t)t->n);
            name[t->n] = '\0';
            free_slot->op = mfe_op_of(name);
        }
    }
    mfe_value_free(request);
    if ((rc = queue(c, frame, len)) != MFE_OK)
        return rc;
    free_slot->used = true;
    free_slot->id = chosen;
    free_slot->data = data;
    c->next_id = chosen + 1;
    if (id)
        *id = chosen;
    return MFE_OK;
}

static int send_simple(mfe_conn *c, mfe_op op, const char *key, uint64_t n, bool with,
                       void *data, uint64_t *id)
{
    mfe_value *r = mfe_request_new(op);
    if (!r)
        return MFE_ENOMEM;
    if (with && mfe_put_uint(r, key, n) != MFE_OK) {
        mfe_value_free(r);
        return MFE_ENOMEM;
    }
    return mfe_conn_send(c, r, data, id, NULL);
}

int mfe_conn_load(mfe_conn *c, void *data, uint64_t *id)
{
    return send_simple(c, MFE_OP_LOAD, NULL, 0, false, data, id);
}

int mfe_conn_subscribe(mfe_conn *c, uint64_t from, void *data, uint64_t *id)
{
    return send_simple(c, MFE_OP_SUBSCRIBE, "from", from, true, data, id);
}

int mfe_conn_ping(mfe_conn *c, void *data, uint64_t *id)
{
    return send_simple(c, MFE_OP_PING, NULL, 0, false, data, id);
}

bool mfe_conn_want_write(const mfe_conn *c)
{
    return c && c->out_len > 0;
}

size_t mfe_conn_output(const mfe_conn *c, const uint8_t **bytes)
{
    if (!c) {
        *bytes = NULL;
        return 0;
    }
    *bytes = c->out;
    return c->out_len;
}

void mfe_conn_consumed(mfe_conn *c, size_t n)
{
    if (!c)
        return;
    if (n > c->out_len)
        n = c->out_len;
    memmove(c->out, c->out + n, c->out_len - n);
    c->out_len -= n;
    /* What moved down leaves a copy behind; a credential may be in it. */
    memset(c->out + c->out_len, 0, n);
}

#if MFE_HAVE_FD
int mfe_conn_write_fd(mfe_conn *c, int fd)
{
    ssize_t n;
    if (!c)
        return MFE_EINVAL;
    if (c->out_len == 0)
        return MFE_OK;
#ifdef MSG_NOSIGNAL
    n = send(fd, c->out, c->out_len, MSG_NOSIGNAL);
    if (n < 0 && errno == ENOTSOCK)
        n = write(fd, c->out, c->out_len);
#else
    n = write(fd, c->out, c->out_len);
#endif
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            return MFE_OK;
        return MFE_EIO;
    }
    mfe_conn_consumed(c, (size_t)n);
    return MFE_OK;
}
#endif

size_t mfe_conn_wanted(const mfe_conn *c)
{
    return mfe_frames_wanted(&c->in);
}

int mfe_conn_feed(mfe_conn *c, const uint8_t *bytes, size_t len)
{
    if (!c)
        return MFE_EINVAL;
    return mfe_frames_push(&c->in, bytes, len);
}

#if MFE_HAVE_FD
int mfe_conn_read_fd(mfe_conn *c, int fd)
{
    uint8_t buf[65536];
    size_t want;
    ssize_t n;
    if (!c)
        return MFE_EINVAL;
    want = mfe_frames_wanted(&c->in);
    if (want > sizeof buf)
        want = sizeof buf;
    n = read(fd, buf, want);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            return MFE_OK;
        return MFE_EIO;
    }
    if (n == 0)
        return MFE_ECLOSED;
    return mfe_frames_push(&c->in, buf, (size_t)n);
}
#endif

static int unexpected(mfe_conn *c, mfe_decode_error *err, const char *what,
                      const mfe_message *m)
{
    mfe_decode_error local;
    if (!err)
        err = &local;
    memset(err, 0, sizeof *err);
    mfe_err_set(err, MFE_E_UNEXPECTED, what, m && m->has_id ? m->id : 0);
    if (m && m->has_id) {
        err->has_id = true;
        err->id = m->id;
    }
    c->st = ST_FAILED;
    return MFE_EPROTO;
}

/* Matches `m` to its request, as the conversation of §4.1 allows. */
static int match(mfe_conn *c, mfe_message *m, mfe_decode_error *err)
{
    slot *s;
    if (c->st == ST_HELLO_SENT) {
        if (m->type == MFE_MSG_AGENT_HELLO) {
            const char *u;
            size_t n;
            /* The agent answers the version the hello said. */
            if (m->v != MFE_OLDEST_VERSION)
                return unexpected(c, err, "an AgentHello of another version", m);
            mfe_as_text(m->user, &u, &n);
            c->user = malloc(n + 1);
            if (!c->user)
                return MFE_ENOMEM;
            memcpy(c->user, u, n);
            c->user[n] = '\0';
            memcpy(c->boot, m->boot, MFE_BOOT_LEN);
            c->st = ST_READY;
            return MFE_OK;
        }
        if (m->type == MFE_MSG_ERROR && !m->has_id) {
            c->st = ST_REFUSED;
            return MFE_OK;
        }
        return unexpected(c, err, "a message before AgentHello", m);
    }
    if (c->st != ST_READY)
        return unexpected(c, err, "a message after the connection ended", m);
    switch (m->type) {
    case MFE_MSG_CHANGED:
    case MFE_MSG_CREDENTIAL_REVOKED:
        return MFE_OK;
    case MFE_MSG_ERROR:
        if (!m->has_id) /* the agent ends the connection after it */
            return MFE_OK;
        /* fall through */
    case MFE_MSG_RECORDS:
    case MFE_MSG_LOADED:
    case MFE_MSG_TOO_OLD:
    case MFE_MSG_ANSWER:
        s = find(c, m->id);
        if (!s) {
            /* A subscriber that falls behind is pushed TooOld with its
             * Subscribe's id, answered already (§4.5). */
            if (m->type == MFE_MSG_TOO_OLD && c->subscribed && m->id == c->subscription) {
                c->subscribed = false;
                m->request_op = MFE_OP_SUBSCRIBE;
                return MFE_OK;
            }
            return unexpected(c, err, "an answer to no outstanding request", m);
        }
        m->request_op = s->op;
        m->request_data = s->data;
        if (m->type == MFE_MSG_RECORDS)
            return MFE_OK;
        if (m->type == MFE_MSG_ANSWER && s->op == MFE_OP_SUBSCRIBE) {
            c->subscribed = true;
            c->subscription = s->id;
        }
        s->used = false;
        return MFE_OK;
    default:
        return unexpected(c, err, "a hello after the hello", m);
    }
}

int mfe_conn_next(mfe_conn *c, mfe_message **out, mfe_decode_error *err)
{
    uint8_t *body;
    size_t len;
    mfe_message *m = NULL;
    int rc;

    if (err)
        memset(err, 0, sizeof *err);
    if (!c || !out)
        return MFE_EINVAL;
    *out = NULL;
    if (c->st == ST_FAILED)
        return MFE_EPROTO;
    rc = mfe_frames_next(&c->in, &body, &len, err);
    if (rc == 0)
        return 0;
    if (rc > 0) {
        rc = mfe_decode_agent(body, len, &m, err);
        free(body);
        if (rc == MFE_OK && (rc = match(c, m, err)) != MFE_OK)
            mfe_message_free(m);
    }
    /* Every error, MFE_ENOMEM too, ends the connection, as mimidfe.h
     * says: a frame taken and not given back is a message missed
     * without a sign (bead mimid-hehk.209). */
    if (rc != MFE_OK) {
        c->st = ST_FAILED;
        return rc;
    }
    *out = m;
    return 1;
}

const uint8_t *mfe_conn_boot(const mfe_conn *c)
{
    return c && c->user ? c->boot : NULL;
}

const char *mfe_conn_user(const mfe_conn *c)
{
    return c ? c->user : NULL;
}
