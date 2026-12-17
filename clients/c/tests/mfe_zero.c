/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The credential buffers are zeroed before free, in an optimised build.
 *
 * The library is compiled at -O2 and linked with malloc, calloc, realloc
 * and free wrapped by the allocator below. It records every allocation's
 * size and watches for a credential's octets. A buffer seen holding them
 * must be all zero when it is freed. The old `memset(p, 0, n); free(p);` is
 * a dead store at -O2, so this program fails against it; ASan cannot see
 * that because the bytes are still inside the allocation when free starts.
 * The wrapping happens at link time, after the compiler has seen free and
 * removed the dead store; a preprocessor allocator would keep it alive.
 *
 * It covers the paths a FrontEndHello's credential takes: the built map,
 * the encoded body, the decoder's copy, the frame, the connection's output
 * and that output growing; a decoded FrontEndHello; the body of a request
 * the decoder refuses; and the frame allocation failing. It also checks
 * mfe_conn_consumed's promise.
 *
 * Not part of the library.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mimidfe.h"

#define MAX_TRACKED 4096u

typedef struct tracked {
    uint8_t *p;
    size_t size;
    int marked;
} tracked;

static tracked slots[MAX_TRACKED];
static const uint8_t *watch;
static size_t watch_len;
static const char *failure;
static unsigned long marked_seen, marked_frees;
static size_t fail_size, failed_size;
static int fail_armed, fired;

/* The allocator the library is compiled to call. */
void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);
void *__real_realloc(void *p, size_t size);
void __real_free(void *p);
void *__wrap_malloc(size_t size);
void *__wrap_calloc(size_t count, size_t size);
void *__wrap_realloc(void *p, size_t size);
void __wrap_free(void *p);

/* The test's controls and observations. */
void mfe_zero_test_watch(const uint8_t *secret, size_t len);
void mfe_zero_test_reset(void);
int mfe_zero_test_failed(void);
const char *mfe_zero_test_failure(void);
size_t mfe_zero_test_live(void);
size_t mfe_zero_test_mark_live(void);
unsigned long mfe_zero_test_marked_frees(void);
int mfe_zero_test_bytes_zero(const void *p, size_t len);
void mfe_zero_test_fail_next_size(size_t size);
int mfe_zero_test_fired(void);
size_t mfe_zero_test_failed_size(void);

static int contains(const uint8_t *p, size_t n, const uint8_t *needle, size_t len)
{
    size_t i;
    if (!len || n < len)
        return 0;
    for (i = 0; i + len <= n; i++) {
        if (p[i] == needle[0] && memcmp(p + i, needle, len) == 0)
            return 1;
    }
    return 0;
}

static int all_zero(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (p[i] != 0)
            return 0;
    }
    return 1;
}

static void fail(const char *why)
{
    if (!failure)
        failure = why;
}

static tracked *find(const void *p)
{
    size_t i;
    for (i = 0; i < MAX_TRACKED; i++) {
        if (slots[i].p == p)
            return &slots[i];
    }
    return NULL;
}

static size_t live_count(void)
{
    size_t i, n = 0;
    for (i = 0; i < MAX_TRACKED; i++) {
        if (slots[i].p)
            n++;
    }
    return n;
}

/* Mark every live allocation that holds the credential now. */
static void scan_live(void)
{
    size_t i;
    if (!watch_len)
        return;
    for (i = 0; i < MAX_TRACKED; i++) {
        if (slots[i].p && !slots[i].marked &&
            contains(slots[i].p, slots[i].size, watch, watch_len)) {
            slots[i].marked = 1;
            marked_seen++;
        }
    }
}

static void track(void *p, size_t size)
{
    size_t i;
    if (!p)
        return;
    for (i = 0; i < MAX_TRACKED; i++) {
        if (!slots[i].p) {
            slots[i].p = p;
            slots[i].size = size;
            slots[i].marked = 0;
            return;
        }
    }
    fail("too many allocations to track");
}

static int allocation_hook(size_t size)
{
    scan_live();
    if (fail_armed && size == fail_size) {
        fail_armed = 0;
        fired = 1;
        failed_size = size;
        return 1;
    }
    return 0;
}

void *__wrap_malloc(size_t size)
{
    void *p;
    if (allocation_hook(size))
        return NULL;
    p = __real_malloc(size);
    track(p, size);
    return p;
}

void *__wrap_calloc(size_t count, size_t size)
{
    void *p;
    if (size && count > (size_t)-1 / size) {
        fail("calloc overflow");
        return NULL;
    }
    if (allocation_hook(count * size))
        return NULL;
    p = __real_calloc(count, size);
    track(p, count * size);
    return p;
}

void *__wrap_realloc(void *p, size_t size)
{
    tracked *old;
    void *q;
    int was_marked = 0;

    scan_live();
    old = p ? find(p) : NULL;
    if (p && !old)
        fail("realloc of an untracked allocation");
    if (old)
        was_marked = old->marked;
    if (fail_armed && size == fail_size) {
        fail_armed = 0;
        fired = 1;
        failed_size = size;
        return NULL;
    }
    q = __real_realloc(p, size);
    if (q && was_marked) {
        /* realloc does not clear the old block: growing the connection's
         * output this way would leave the credential in it. */
        fail("a buffer holding the credential was reallocated");
    }
    if (q) {
        if (old) {
            old->p = q;
            old->size = size;
        } else {
            track(q, size);
        }
    }
    return q;
}

void __wrap_free(void *p)
{
    tracked *t;
    if (!p)
        return;
    scan_live();
    t = find(p);
    if (!t) {
        fail("free of an untracked allocation");
        __real_free(p);
        return;
    }
    if (t->marked) {
        if (!all_zero(t->p, t->size))
            fail("a buffer holding the credential was not zeroed before free");
        marked_frees++;
    }
    t->p = NULL;
    __real_free(p);
}

void mfe_zero_test_watch(const uint8_t *secret, size_t len)
{
    watch = secret;
    watch_len = len;
}

void mfe_zero_test_reset(void)
{
    size_t i;
    if (live_count())
        fail("a library allocation was still live at the end of a case");
    for (i = 0; i < MAX_TRACKED; i++) {
        slots[i].p = NULL;
        slots[i].size = 0;
        slots[i].marked = 0;
    }
    failure = NULL;
    marked_seen = marked_frees = 0;
    fail_armed = fired = 0;
    fail_size = failed_size = 0;
}

int mfe_zero_test_failed(void)
{
    return failure != NULL;
}

const char *mfe_zero_test_failure(void)
{
    return failure;
}

size_t mfe_zero_test_live(void)
{
    return live_count();
}

size_t mfe_zero_test_mark_live(void)
{
    size_t i, n = 0;
    scan_live();
    for (i = 0; i < MAX_TRACKED; i++) {
        if (slots[i].p && slots[i].marked)
            n++;
    }
    return n;
}

unsigned long mfe_zero_test_marked_frees(void)
{
    return marked_frees;
}

int mfe_zero_test_bytes_zero(const void *p, size_t len)
{
    tracked *t = find(p);
    if (!t || len > t->size)
        return 0;
    return all_zero(t->p, len);
}

void mfe_zero_test_fail_next_size(size_t size)
{
    fail_size = size;
    failed_size = 0;
    fired = 0;
    fail_armed = 1;
}

int mfe_zero_test_fired(void)
{
    return fired;
}

size_t mfe_zero_test_failed_size(void)
{
    return failed_size;
}

/* ---- The cases --------------------------------------------------------- */

static const uint8_t canary[32] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
    0x5a, 0xa5, 0xc3, 0x3c, 0x69, 0x96, 0xf0, 0x0f
};

static void die(const char *what)
{
    fprintf(stderr, "mfe-zero: %s\n", what);
    exit(1);
}

static void reset(void)
{
    if (mfe_zero_test_live() != 0)
        die("a library allocation survived its case");
    mfe_zero_test_reset();
}

static void clean(const char *what, unsigned long at_least)
{
    if (mfe_zero_test_failed()) {
        fprintf(stderr, "mfe-zero: %s: %s\n", what, mfe_zero_test_failure());
        exit(1);
    }
    if (mfe_zero_test_marked_frees() < at_least) {
        fprintf(stderr, "mfe-zero: %s: only %lu credential buffers reached free\n",
                what, mfe_zero_test_marked_frees());
        exit(1);
    }
}

static void built_values_are_zeroed(void)
{
    mfe_value *map;
    reset();
    map = mfe_map_new();
    if (!map)
        die("mfe_map_new");
    if (mfe_put_bytes(map, "credential", canary, sizeof canary) != MFE_OK)
        die("mfe_put_bytes");
    if (mfe_zero_test_mark_live() < 1)
        die("the built credential was not seen in an allocation");
    mfe_value_free(map);
    clean("mfe_value_free", 1);
}

static void hello_output_is_zeroed(void)
{
    mfe_conn *c;
    mfe_decode_error e;
    const uint8_t *out;
    size_t n;

    reset();
    c = mfe_conn_new();
    if (!c)
        die("mfe_conn_new");
    if (mfe_conn_hello(c, "zero", "one", canary, sizeof canary, &e) != MFE_OK)
        die("mfe_conn_hello");
    n = mfe_conn_output(c, &out);
    if (n <= MFE_FRAME_PREFIX_LEN + sizeof canary || !out)
        die("the hello output does not hold the credential");
    if (mfe_zero_test_mark_live() < 1)
        die("the queued credential was not seen in an allocation");
    mfe_conn_free(c);
    clean("the hello", 5);
}

static void growing_output_is_zeroed(void)
{
    static const uint8_t padding[512] = {0};
    mfe_conn *c;
    mfe_value *r;
    mfe_decode_error e;
    const uint8_t *out;
    uint64_t id;
    size_t n;

    reset();
    c = mfe_conn_new();
    r = mfe_request_new(MFE_OP_PING);
    if (!c || !r)
        die("growing the output: allocation");
    if (mfe_conn_hello(c, "zero", "one", canary, sizeof canary, &e) != MFE_OK)
        die("growing the output: hello");
    if (mfe_zero_test_mark_live() < 1)
        die("growing the output: credential not seen");
    if (mfe_put_bytes(r, "padding", padding, sizeof padding) != MFE_OK)
        die("growing the output: padding");
    if (mfe_conn_send(c, r, NULL, &id, &e) != MFE_OK)
        die("growing the output: send");
    n = mfe_conn_output(c, &out);
    if (n <= 256 || !out)
        die("growing the output did not grow past its first allocation");
    if (mfe_zero_test_mark_live() < 1)
        die("growing the output: copy not seen");
    mfe_conn_free(c);
    clean("growing the output", 2);
}

static void refused_request_body_is_zeroed(void)
{
    mfe_conn *c;
    mfe_value *r;
    mfe_decode_error e;
    uint64_t id;

    reset();
    c = mfe_conn_new();
    r = mfe_map_new();
    if (!c || !r)
        die("refused request: allocation");
    if (mfe_conn_hello(c, "zero", "one", canary, sizeof canary, &e) != MFE_OK)
        die("refused request: hello");
    if (mfe_put_uint(r, "t", 5) != MFE_OK ||
        mfe_put_bytes(r, "padding", canary, sizeof canary) != MFE_OK)
        die("refused request: build");
    if (mfe_conn_send(c, r, NULL, &id, &e) != MFE_EINVAL)
        die("refused request: the bad type was not refused");
    if (mfe_zero_test_mark_live() < 1)
        die("refused request: credential not seen");
    mfe_conn_free(c);
    clean("a request the decoder refuses", 4);
}

static size_t hello_frame_len(const uint8_t *credential, size_t credential_len)
{
    mfe_conn *c;
    mfe_decode_error e;
    const uint8_t *out;
    size_t n;

    reset();
    c = mfe_conn_new();
    if (!c)
        die("frame size: mfe_conn_new");
    if (mfe_conn_hello(c, "zero", "one", credential, credential_len, &e) != MFE_OK)
        die("frame size: hello");
    n = mfe_conn_output(c, &out);
    if (n <= MFE_FRAME_PREFIX_LEN)
        die("frame size: no frame");
    mfe_conn_free(c);
    clean("frame size", 5);
    return n;
}

static void frame_allocation_failure_is_zeroed(void)
{
    uint8_t credential[200];
    mfe_conn *c;
    mfe_decode_error e;
    size_t i, frame_len;
    int rc;

    for (i = 0; i < sizeof credential; i++)
        credential[i] = (uint8_t)(i * 13u + 7u);
    memcpy(credential, canary, sizeof canary);
    frame_len = hello_frame_len(credential, sizeof credential);

    reset();
    c = mfe_conn_new();
    if (!c)
        die("frame failure: mfe_conn_new");
    mfe_zero_test_fail_next_size(frame_len);
    rc = mfe_conn_hello(c, "zero", "one", credential, sizeof credential, &e);
    if (!mfe_zero_test_fired() || mfe_zero_test_failed_size() != frame_len)
        die("frame failure: the frame allocation was not the one that failed");
    if (rc != MFE_ENOMEM)
        die("frame failure: the failed allocation was not reported");
    mfe_conn_free(c);
    clean("a failed frame allocation", 3);
}

static void decoded_hello_is_zeroed(void)
{
    uint8_t frame[1024];
    mfe_conn *c;
    mfe_decode_error e;
    mfe_message *m = NULL;
    const uint8_t *out;
    size_t n;

    reset();
    c = mfe_conn_new();
    if (!c)
        die("decoded hello: mfe_conn_new");
    if (mfe_conn_hello(c, "zero", "one", canary, sizeof canary, &e) != MFE_OK)
        die("decoded hello: hello");
    n = mfe_conn_output(c, &out);
    if (n > sizeof frame)
        die("decoded hello: frame too large for the test");
    memcpy(frame, out, n);
    mfe_conn_free(c);
    clean("decoded hello: setup", 5);

    reset();
    if (mfe_decode_front_end(frame + MFE_FRAME_PREFIX_LEN,
                             n - MFE_FRAME_PREFIX_LEN, &m, &e) != MFE_OK)
        die("decoded hello: decode");
    if (!m || m->type != MFE_MSG_FRONT_END_HELLO)
        die("decoded hello: wrong message type");
    if (mfe_zero_test_mark_live() < 1)
        die("decoded hello: the body copy was not seen");
    mfe_message_free(m);
    clean("decoded hello", 1);
}

static void consumed_output_is_zeroed(void)
{
    mfe_conn *c;
    mfe_decode_error e;
    const uint8_t *out, *after;
    size_t n;

    reset();
    c = mfe_conn_new();
    if (!c)
        die("consumed output: mfe_conn_new");
    if (mfe_conn_hello(c, "zero", "one", canary, sizeof canary, &e) != MFE_OK)
        die("consumed output: hello");
    n = mfe_conn_output(c, &out);
    if (!n || !out)
        die("consumed output: nothing queued");
    if (mfe_zero_test_mark_live() < 1)
        die("consumed output: credential not seen");
    mfe_conn_consumed(c, n);
    if (mfe_conn_output(c, &after) != 0)
        die("consumed output: bytes are still queued");
    if (!mfe_zero_test_bytes_zero(out, n))
        die("consumed output: the consumed octets were not zeroed");
    mfe_conn_free(c);
    clean("consumed output", 5);
}

int main(void)
{
    mfe_zero_test_watch(canary, sizeof canary);
    built_values_are_zeroed();
    hello_output_is_zeroed();
    growing_output_is_zeroed();
    refused_request_body_is_zeroed();
    frame_allocation_failure_is_zeroed();
    decoded_hello_is_zeroed();
    consumed_output_is_zeroed();
    printf("mfe-zero: ok\n");
    return 0;
}