/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The strict CBOR reader: mimid_live::cbor::decode (crates/mimid-live/
 * src/cbor.rs) step by step, so that every refusal is the Rust one, met
 * in the Rust order (decision mimid-1wgh.287). It refuses:
 *
 * - indefinite lengths (RFC 8949 §3.2.2, §3.2.3) and the reserved
 *   additional information 28 to 30;
 * - an integer, length or count not in its shortest form (§4.2.1);
 * - a length or count larger than the octets left, before anything is
 *   allocated for it;
 * - text that is not UTF-8 (TinyCBOR's get_utf8: no overlong form, no
 *   surrogate, nothing past U+10FFFF);
 * - a map key that is not text, and a key twice in one map (found by
 *   sorting the keys, so in O(n log n));
 * - tags, floats, `undefined` and every simple value but false, true and
 *   null;
 * - nesting deeper than MFE_MAX_DEPTH;
 * - octets after the item.
 *
 * Key order is not this reader's: mfe_keys_sorted checks it once the
 * item is read, as mimid-frontend does after mimid-live has decoded.
 */
#include <stdlib.h>
#include <string.h>

#include "internal.h"
#include "utf8_p.h"

typedef struct reader {
    const uint8_t *bytes;
    size_t len;
    size_t at;
    mfe_arena *arena;
    mfe_decode_error *err;
} reader;

static int fail(reader *r, mfe_error_kind kind)
{
    mfe_err_set(r->err, kind, NULL, 0);
    return MFE_EPROTO;
}

static int take(reader *r, size_t n, const uint8_t **out)
{
    if (n > r->len - r->at)
        return fail(r, MFE_E_CBOR_TRUNCATED);
    *out = r->bytes + r->at;
    r->at += n;
    return MFE_OK;
}

/* The argument of a head whose additional information is `info`,
 * refusing a longer form than needed. */
static int argument(reader *r, uint8_t info, uint64_t *value)
{
    const uint8_t *p;
    uint64_t v = 0, min;
    size_t width, i;
    int rc;

    if (info < 24) {
        *value = info;
        return MFE_OK;
    }
    switch (info) {
    case 24: width = 1; min = 24; break;
    case 25: width = 2; min = 0x100; break;
    case 26: width = 4; min = 0x10000; break;
    case 27: width = 8; min = UINT64_C(0x100000000); break;
    case 31: return fail(r, MFE_E_CBOR_INDEFINITE);
    default: return fail(r, MFE_E_CBOR_RESERVED);
    }
    if ((rc = take(r, width, &p)) != MFE_OK)
        return rc;
    for (i = 0; i < width; i++)
        v = (v << 8) | p[i];
    if (v < min)
        return fail(r, MFE_E_CBOR_NOT_SHORTEST);
    *value = v;
    return MFE_OK;
}

/* A length or count, which cannot exceed what is left of the input
 * (each item takes at least one octet). */
static int length(reader *r, uint8_t info, size_t *n)
{
    uint64_t v;
    int rc = argument(r, info, &v);
    if (rc != MFE_OK)
        return rc;
    if (v > (uint64_t)(r->len - r->at))
        return fail(r, MFE_E_CBOR_TRUNCATED);
    *n = (size_t)v;
    return MFE_OK;
}

static bool utf8(const uint8_t *p, size_t n)
{
    const uint8_t *end = p + n;
    while (p < end) {
        if (get_utf8(&p, end) == ~0U)
            return false;
    }
    return true;
}

static int node(reader *r, mfe_type type, mfe_value **out)
{
    mfe_value *v = mfe_arena_node(r->arena);
    if (!v)
        return MFE_ENOMEM;
    v->type = type;
    *out = v;
    return MFE_OK;
}

static int item(reader *r, size_t depth, mfe_value **out);

/* The keys of one map, as read. */
typedef struct keyset {
    const mfe_value **at;
    size_t n, cap;
} keyset;

static int key_order(const void *a, const void *b)
{
    const mfe_value *x = *(const mfe_value *const *)a;
    const mfe_value *y = *(const mfe_value *const *)b;
    if (x->n != y->n)
        return x->n < y->n ? -1 : 1;
    return x->n == 0 ? 0 : memcmp(x->bytes, y->bytes, x->n);
}

/* Whether two of the keys are equal. Equal text keys are equal
 * encodings, both being shortest. Sorted, equal keys are neighbours, so
 * this is O(n log n) whatever order they came in: comparing each key
 * with every one before it let one frame of a million keys hold the
 * reader for hours (bead mimid-hehk.10). A sort rather than a hash set,
 * because C has no keyed hash for keys an attacker chooses. */
static bool keys_repeat(keyset *ks)
{
    size_t i;
    if (ks->n < 2)
        return false;
    qsort(ks->at, ks->n, sizeof *ks->at, key_order);
    for (i = 1; i < ks->n; i++) {
        if (key_order(&ks->at[i - 1], &ks->at[i]) == 0)
            return true;
    }
    return false;
}

/* Reads map `v`'s v->n pairs, linking them and noting each key in `ks`,
 * which grows with the keys read, not with the count the head claims. */
static int pairs(reader *r, size_t depth, mfe_value *v, keyset *ks)
{
    mfe_value *last = NULL, *key, *val;
    size_t i;
    int rc;

    for (i = 0; i < v->n; i++) {
        if ((rc = item(r, depth + 1, &key)) != MFE_OK)
            return rc;
        if (key->type != MFE_TEXT)
            return fail(r, MFE_E_CBOR_NON_TEXT_KEY);
        if (ks->n == ks->cap) {
            size_t cap = ks->cap ? ks->cap * 2 : 16;
            const mfe_value **at = realloc(ks->at, cap * sizeof *at);
            if (!at)
                return MFE_ENOMEM;
            ks->at = at;
            ks->cap = cap;
        }
        ks->at[ks->n++] = key;
        if ((rc = item(r, depth + 1, &val)) != MFE_OK)
            return rc;
        key->next = val;
        if (last)
            last->next = key;
        else
            v->first = key;
        last = val;
    }
    return MFE_OK;
}

static int item(reader *r, size_t depth, mfe_value **out)
{
    const uint8_t *head, *p;
    uint8_t major, info;
    uint64_t arg;
    size_t n, i;
    mfe_value *v, *last = NULL;
    int rc;

    if ((rc = take(r, 1, &head)) != MFE_OK)
        return rc;
    major = (uint8_t)(head[0] >> 5);
    info = (uint8_t)(head[0] & 0x1f);
    switch (major) {
    case 0:
    case 1:
        if ((rc = argument(r, info, &arg)) != MFE_OK)
            return rc;
        if ((rc = node(r, major == 0 ? MFE_UINT : MFE_NINT, &v)) != MFE_OK)
            return rc;
        v->n = arg;
        break;
    case 2:
    case 3:
        if ((rc = length(r, info, &n)) != MFE_OK)
            return rc;
        if ((rc = take(r, n, &p)) != MFE_OK)
            return rc;
        if (major == 3 && !utf8(p, n))
            return fail(r, MFE_E_CBOR_INVALID_UTF8);
        if ((rc = node(r, major == 2 ? MFE_BYTES : MFE_TEXT, &v)) != MFE_OK)
            return rc;
        v->n = n;
        v->bytes = p;
        break;
    case 4:
    case 5:
        if (depth >= MFE_MAX_DEPTH)
            return fail(r, MFE_E_CBOR_TOO_DEEP);
        if ((rc = length(r, info, &n)) != MFE_OK)
            return rc;
        if ((rc = node(r, major == 4 ? MFE_ARRAY : MFE_MAP, &v)) != MFE_OK)
            return rc;
        v->n = n;
        if (major == 5) {
            keyset ks = {NULL, 0, 0};
            rc = pairs(r, depth, v, &ks);
            /* A key twice before whatever stopped the map is the error
             * Rust meets first: it checks each key as it reads it. */
            if (rc != MFE_ENOMEM && keys_repeat(&ks))
                rc = fail(r, MFE_E_CBOR_DUPLICATE_KEY);
            free(ks.at);
            if (rc != MFE_OK)
                return rc;
            break;
        }
        for (i = 0; i < n; i++) {
            mfe_value *val;
            if ((rc = item(r, depth + 1, &val)) != MFE_OK)
                return rc;
            if (last)
                last->next = val;
            else
                v->first = val;
            last = val;
        }
        break;
    case 7:
        switch (info) {
        case 20:
        case 21:
            if ((rc = node(r, MFE_BOOL, &v)) != MFE_OK)
                return rc;
            v->n = info == 21;
            break;
        case 22:
            if ((rc = node(r, MFE_NULL, &v)) != MFE_OK)
                return rc;
            break;
        case 31:
            return fail(r, MFE_E_CBOR_INDEFINITE);
        default:
            mfe_err_set(r->err, MFE_E_CBOR_UNSUPPORTED, NULL, 0);
            if (r->err) {
                r->err->major = major;
                r->err->info = info;
            }
            return MFE_EPROTO;
        }
        break;
    default: /* major type 6, tags */
        mfe_err_set(r->err, MFE_E_CBOR_UNSUPPORTED, NULL, 0);
        if (r->err) {
            r->err->major = major;
            r->err->info = info;
        }
        return MFE_EPROTO;
    }
    *out = v;
    return MFE_OK;
}

int mfe_read_item(const uint8_t *bytes, size_t len, mfe_arena *arena,
                  mfe_value **out, mfe_decode_error *err)
{
    reader r;
    mfe_value *v;
    int rc;

    r.bytes = bytes;
    r.len = len;
    r.at = 0;
    r.arena = arena;
    r.err = err;
    if ((rc = item(&r, 0, &v)) != MFE_OK)
        return rc;
    if (r.at != len) {
        mfe_err_set(err, MFE_E_CBOR_TRAILING_BYTES, NULL, (uint64_t)(len - r.at));
        return MFE_EPROTO;
    }
    *out = v;
    return MFE_OK;
}

static bool key_before(const mfe_value *a, const mfe_value *b)
{
    if (a->n != b->n)
        return a->n < b->n;
    return a->n != 0 && memcmp(a->bytes, b->bytes, a->n) < 0;
}

bool mfe_keys_sorted(const mfe_value *v)
{
    const mfe_value *c;
    if (v->type == MFE_ARRAY) {
        for (c = v->first; c; c = c->next) {
            if (!mfe_keys_sorted(c))
                return false;
        }
    } else if (v->type == MFE_MAP) {
        const mfe_value *prev = NULL;
        for (c = v->first; c; c = c->next->next) {
            if (prev && !key_before(prev, c))
                return false;
            if (!mfe_keys_sorted(c->next))
                return false;
            prev = c;
        }
    }
    return true;
}
