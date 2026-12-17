/* SPDX-License-Identifier: Apache-2.0 */
/* What the library's files share. Not installed. */
#ifndef MIMIDFE_INTERNAL_H
#define MIMIDFE_INTERNAL_H

#include "mimidfe.h"

/* mfe_value.flags */
#define MFE_F_BUILT 1u  /* made by the builder: free with mfe_value_free */
#define MFE_F_OWNED 2u  /* bytes is the node's own copy */
#define MFE_F_TAKEN 4u  /* a map key the message decoder has read */

/* Nodes of a decoded message, in blocks that never move, so that a tree
 * of first/next pointers can be built in one pass. */
typedef struct mfe_block {
    struct mfe_block *next;
    size_t used, cap;
    mfe_value nodes[];
} mfe_block;

typedef struct mfe_arena {
    mfe_block *head;
    size_t total; /* nodes handed out */
} mfe_arena;

mfe_value *mfe_arena_node(mfe_arena *a);
void mfe_arena_free(mfe_arena *a);

/* Reads `len` octets at `bytes` as exactly one CBOR item of the profile,
 * refusing exactly what mimid_live::cbor::decode refuses, in its order.
 * The tree's strings point into `bytes`. MFE_OK, MFE_EPROTO (err set) or
 * MFE_ENOMEM. */
int mfe_read_item(const uint8_t *bytes, size_t len, mfe_arena *arena,
                  mfe_value **out, mfe_decode_error *err);

/* Whether every map in `v` has its keys in the core deterministic order
 * (encoded bytes, which for text is shorter first, then bytewise). */
bool mfe_keys_sorted(const mfe_value *v);

/* Error setters. */
void mfe_err_set(mfe_decode_error *e, mfe_error_kind kind, const char *member,
                 uint64_t n);
void mfe_err_value(mfe_decode_error *e, mfe_error_kind kind,
                   const char *member, const uint8_t *value, size_t len);

/* Zeroes `len` octets at `bytes`. The volatile writes are observable, so a
 * compiler cannot remove them as dead stores when the next call is free:
 * these buffers may hold a credential. `bytes` is const because the
 * decoded values that point into such a buffer are const; the allocation
 * itself is writable. */
static inline void mfe_zero(const void *bytes, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)bytes;
    size_t i;
    for (i = 0; i < len; i++)
        p[i] = 0;
}

/* Whether text `v` equals the n octets at s. */
bool mfe_text_eqn(const mfe_value *v, const char *s, size_t n);

#endif
