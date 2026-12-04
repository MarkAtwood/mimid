/* SPDX-License-Identifier: Apache-2.0 */
/* Values: the decoded arena, reading by key, building, and writing with
 * TinyCBOR in the core deterministic encoding. */
#include <stdlib.h>
#include <string.h>

#include "cbor.h"
#include "internal.h"

/* ---- The arena of a decoded message ---------------------------------- */

#define BLOCK_NODES 64u

mfe_value *mfe_arena_node(mfe_arena *a)
{
    mfe_block *b = a->head;
    mfe_value *v;
    if (!b || b->used == b->cap) {
        /* Double each block, so a frame of many small items costs few
         * allocations; capped so that one block stays modest. */
        size_t cap = b ? b->cap * 2 : BLOCK_NODES;
        if (cap > 65536u)
            cap = 65536u;
        b = malloc(sizeof(mfe_block) + cap * sizeof(mfe_value));
        if (!b)
            return NULL;
        b->next = a->head;
        b->used = 0;
        b->cap = cap;
        a->head = b;
    }
    v = &b->nodes[b->used++];
    memset(v, 0, sizeof *v);
    a->total++;
    return v;
}

void mfe_arena_free(mfe_arena *a)
{
    mfe_block *b = a->head;
    while (b) {
        mfe_block *next = b->next;
        free(b);
        b = next;
    }
    a->head = NULL;
    a->total = 0;
}

/* ---- Reading ---------------------------------------------------------- */

bool mfe_text_eqn(const mfe_value *v, const char *s, size_t n)
{
    return v && v->type == MFE_TEXT && v->n == n &&
           (n == 0 || memcmp(v->bytes, s, n) == 0);
}

bool mfe_text_eq(const mfe_value *v, const char *s)
{
    return s && mfe_text_eqn(v, s, strlen(s));
}

const mfe_value *mfe_get(const mfe_value *map, const char *key)
{
    const mfe_value *k;
    size_t n;
    if (!map || map->type != MFE_MAP || !key)
        return NULL;
    n = strlen(key);
    for (k = map->first; k; k = k->next->next) {
        if (mfe_text_eqn(k, key, n))
            return k->next;
    }
    return NULL;
}

const mfe_value *mfe_at(const mfe_value *array, size_t i)
{
    const mfe_value *c;
    if (!array || array->type != MFE_ARRAY || i >= array->n)
        return NULL;
    for (c = array->first; c && i > 0; c = c->next)
        i--;
    return c;
}

bool mfe_as_uint(const mfe_value *v, uint64_t *out)
{
    if (!v || v->type != MFE_UINT)
        return false;
    if (out)
        *out = v->n;
    return true;
}

bool mfe_as_int(const mfe_value *v, int64_t *out)
{
    if (!v)
        return false;
    if (v->type == MFE_UINT && v->n <= (uint64_t)INT64_MAX) {
        if (out)
            *out = (int64_t)v->n;
        return true;
    }
    if (v->type == MFE_NINT && v->n <= (uint64_t)INT64_MAX) {
        if (out)
            *out = -1 - (int64_t)v->n;
        return true;
    }
    return false;
}

bool mfe_as_bool(const mfe_value *v, bool *out)
{
    if (!v || v->type != MFE_BOOL)
        return false;
    if (out)
        *out = v->n != 0;
    return true;
}

bool mfe_as_text(const mfe_value *v, const char **text, size_t *len)
{
    if (!v || v->type != MFE_TEXT)
        return false;
    if (text)
        *text = v->n ? (const char *)v->bytes : "";
    if (len)
        *len = (size_t)v->n;
    return true;
}

bool mfe_as_bytes(const mfe_value *v, const uint8_t **bytes, size_t *len)
{
    if (!v || v->type != MFE_BYTES)
        return false;
    if (bytes)
        *bytes = v->bytes;
    if (len)
        *len = (size_t)v->n;
    return true;
}

bool mfe_is_null(const mfe_value *v)
{
    return v && v->type == MFE_NULL;
}

char *mfe_text_dup(const mfe_value *v)
{
    char *s;
    if (!v || v->type != MFE_TEXT)
        return NULL;
    if (v->n && memchr(v->bytes, 0, (size_t)v->n))
        return NULL;
    s = malloc((size_t)v->n + 1);
    if (!s)
        return NULL;
    if (v->n)
        memcpy(s, v->bytes, (size_t)v->n);
    s[v->n] = '\0';
    return s;
}

/* ---- Building --------------------------------------------------------- */

static mfe_value *built(mfe_type type)
{
    mfe_value *v = calloc(1, sizeof *v);
    if (v) {
        v->type = type;
        v->flags = MFE_F_BUILT;
    }
    return v;
}

mfe_value *mfe_map_new(void) { return built(MFE_MAP); }
mfe_value *mfe_array_new(void) { return built(MFE_ARRAY); }

void mfe_value_free(mfe_value *v)
{
    mfe_value *c;
    if (!v || !(v->flags & MFE_F_BUILT))
        return;
    c = v->first;
    while (c) {
        mfe_value *next = c->next;
        mfe_value_free(c);
        c = next;
    }
    if (v->flags & MFE_F_OWNED) {
        /* A byte string may be a credential: zero it before it goes. */
        volatile uint8_t *p = (volatile uint8_t *)v->bytes;
        size_t i;
        for (i = 0; i < v->n; i++)
            p[i] = 0;
        free((void *)v->bytes);
    }
    free(v);
}

static mfe_value *string(mfe_type type, const void *bytes, size_t len)
{
    mfe_value *v;
    uint8_t *copy = NULL;
    if (len && !bytes)
        return NULL;
    if (len) {
        copy = malloc(len);
        if (!copy)
            return NULL;
        memcpy(copy, bytes, len);
    }
    v = built(type);
    if (!v) {
        free(copy);
        return NULL;
    }
    v->n = len;
    v->bytes = copy;
    if (copy)
        v->flags |= MFE_F_OWNED;
    return v;
}

static void append(mfe_value *container, mfe_value *first, mfe_value *last)
{
    mfe_value *c = container->first;
    if (!c) {
        container->first = first;
    } else {
        while (c->next)
            c = c->next;
        c->next = first;
    }
    last->next = NULL;
    container->n++;
}

int mfe_put_value(mfe_value *map, const char *key, mfe_value *child)
{
    mfe_value *k;
    if (!map || map->type != MFE_MAP || !(map->flags & MFE_F_BUILT) || !key ||
        !child || !(child->flags & MFE_F_BUILT)) {
        mfe_value_free(child);
        return MFE_EINVAL;
    }
    k = string(MFE_TEXT, key, strlen(key));
    if (!k) {
        mfe_value_free(child);
        return MFE_ENOMEM;
    }
    k->next = child;
    append(map, k, child);
    return MFE_OK;
}

static int put(mfe_value *map, const char *key, mfe_value *child)
{
    if (!child)
        return MFE_ENOMEM;
    return mfe_put_value(map, key, child);
}

int mfe_put_uint(mfe_value *map, const char *key, uint64_t n)
{
    mfe_value *v = built(MFE_UINT);
    if (v)
        v->n = n;
    return put(map, key, v);
}

int mfe_put_int(mfe_value *map, const char *key, int64_t n)
{
    mfe_value *v = built(n < 0 ? MFE_NINT : MFE_UINT);
    if (v)
        /* -1 - m == n, so m == -1 - n, in range for n < 0. */
        v->n = n < 0 ? (uint64_t)(-1 - n) : (uint64_t)n;
    return put(map, key, v);
}

int mfe_put_bool(mfe_value *map, const char *key, bool b)
{
    mfe_value *v = built(MFE_BOOL);
    if (v)
        v->n = b ? 1 : 0;
    return put(map, key, v);
}

int mfe_put_null(mfe_value *map, const char *key)
{
    return put(map, key, built(MFE_NULL));
}

int mfe_put_text(mfe_value *map, const char *key, const char *text, size_t len)
{
    if (len && !text)
        return MFE_EINVAL;
    return put(map, key, string(MFE_TEXT, text, len));
}

int mfe_put_textz(mfe_value *map, const char *key, const char *text)
{
    if (!text)
        return MFE_EINVAL;
    return mfe_put_text(map, key, text, strlen(text));
}

int mfe_put_bytes(mfe_value *map, const char *key, const uint8_t *bytes, size_t len)
{
    if (len && !bytes)
        return MFE_EINVAL;
    return put(map, key, string(MFE_BYTES, bytes, len));
}

int mfe_push_value(mfe_value *array, mfe_value *child)
{
    if (!array || array->type != MFE_ARRAY || !(array->flags & MFE_F_BUILT) ||
        !child || !(child->flags & MFE_F_BUILT)) {
        mfe_value_free(child);
        return MFE_EINVAL;
    }
    append(array, child, child);
    return MFE_OK;
}

int mfe_push_text(mfe_value *array, const char *text, size_t len)
{
    mfe_value *v;
    if (len && !text)
        return MFE_EINVAL;
    v = string(MFE_TEXT, text, len);
    if (!v)
        return MFE_ENOMEM;
    return mfe_push_value(array, v);
}

int mfe_push_textz(mfe_value *array, const char *text)
{
    if (!text)
        return MFE_EINVAL;
    return mfe_push_text(array, text, strlen(text));
}

/* ---- Writing ---------------------------------------------------------- */

static size_t head_len(uint64_t n)
{
    if (n < 24)
        return 1;
    if (n <= 0xff)
        return 2;
    if (n <= 0xffff)
        return 3;
    if (n <= 0xffffffffu)
        return 5;
    return 9;
}

/* The encoded size of v, or SIZE_MAX past what a size_t holds. */
static size_t encoded_len(const mfe_value *v)
{
    size_t total = head_len(v->n), part;
    const mfe_value *c;
    switch (v->type) {
    case MFE_UINT:
    case MFE_NINT:
        return total;
    case MFE_BYTES:
    case MFE_TEXT:
        if (v->n > SIZE_MAX - total)
            return SIZE_MAX;
        return total + (size_t)v->n;
    case MFE_ARRAY:
    case MFE_MAP:
        for (c = v->first; c; c = c->next) {
            part = encoded_len(c);
            if (part == SIZE_MAX || part > SIZE_MAX - 1 - total)
                return SIZE_MAX;
            total += part;
        }
        return total;
    case MFE_BOOL:
    case MFE_NULL:
        return 1;
    }
    return SIZE_MAX;
}

static int compare_keys(const void *a, const void *b)
{
    const mfe_value *x = *(const mfe_value *const *)a;
    const mfe_value *y = *(const mfe_value *const *)b;
    int c;
    if (x->n != y->n)
        return x->n < y->n ? -1 : 1;
    if (x->n == 0)
        return 0;
    c = memcmp(x->bytes, y->bytes, (size_t)x->n);
    return c < 0 ? -1 : c > 0;
}

static CborError emit(CborEncoder *enc, const mfe_value *v)
{
    CborEncoder inner;
    CborError e;
    const mfe_value *c;
    switch (v->type) {
    case MFE_UINT:
        return cbor_encode_uint(enc, v->n);
    case MFE_NINT:
        /* TinyCBOR takes the absolute value, -1 - n's: n + 1, which wraps
         * to 0 for n = 2^64 - 1, and it subtracts the 1 again. */
        return cbor_encode_negative_int(enc, v->n + 1);
    case MFE_BYTES:
        return cbor_encode_byte_string(enc, v->n ? v->bytes : (const uint8_t *)"",
                                       (size_t)v->n);
    case MFE_TEXT:
        return cbor_encode_text_string(enc, v->n ? (const char *)v->bytes : "",
                                       (size_t)v->n);
    case MFE_ARRAY:
        if ((e = cbor_encoder_create_array(enc, &inner, (size_t)v->n)) != CborNoError)
            return e;
        for (c = v->first; c; c = c->next) {
            if ((e = emit(&inner, c)) != CborNoError)
                return e;
        }
        return cbor_encoder_close_container(enc, &inner);
    case MFE_MAP: {
        /* Keys sorted by their encoded bytes (RFC 8949 §4.2.1): for text,
         * shorter first, then bytewise. */
        const mfe_value **keys = NULL;
        size_t i = 0;
        if (v->n) {
            keys = malloc((size_t)v->n * sizeof *keys);
            if (!keys)
                return CborErrorOutOfMemory;
            for (c = v->first; c && i < v->n; c = c->next->next)
                keys[i++] = c;
            qsort(keys, i, sizeof *keys, compare_keys);
        }
        e = cbor_encoder_create_map(enc, &inner, (size_t)v->n);
        for (i = 0; e == CborNoError && i < v->n; i++) {
            if ((e = emit(&inner, keys[i])) == CborNoError)
                e = emit(&inner, keys[i]->next);
        }
        free(keys);
        if (e != CborNoError)
            return e;
        return cbor_encoder_close_container(enc, &inner);
    }
    case MFE_BOOL:
        return cbor_encode_boolean(enc, v->n != 0);
    case MFE_NULL:
        return cbor_encode_null(enc);
    }
    return CborErrorUnknownType;
}

int mfe_encode(const mfe_value *v, uint8_t **out, size_t *len)
{
    CborEncoder enc;
    CborError e;
    size_t size;
    uint8_t *buf;

    if (!v || !out || !len)
        return MFE_EINVAL;
    *out = NULL;
    *len = 0;
    size = encoded_len(v);
    if (size == SIZE_MAX)
        return MFE_ENOMEM;
    buf = malloc(size ? size : 1);
    if (!buf)
        return MFE_ENOMEM;
    cbor_encoder_init(&enc, buf, size, 0);
    e = emit(&enc, v);
    if (e != CborNoError || cbor_encoder_get_buffer_size(&enc, buf) != size) {
        free(buf);
        return e == CborErrorOutOfMemory ? MFE_ENOMEM : MFE_EINVAL;
    }
    *out = buf;
    *len = size;
    return MFE_OK;
}
