/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The program crates/mimid-frontend-ctest runs to fail one allocation of
 * libmimidfe at a time (tests/allocfail.rs; bead mimid-hehk.209). The
 * build compiles the library a second time for it, with malloc, calloc
 * and realloc defined to the functions below, which fail the allocation
 * `n` counted from when they are armed.
 *
 *   mfe-allocfail <n>      a connection that has sent its hello and a
 *                          Load is fed the agent's frames on stdin, then
 *                          armed, then asked for messages until one call
 *                          fails or none is left. Prints "message <type>"
 *                          for each, "rc <rc>" for the call that ended,
 *                          after a failure "then <rc>" for the next call,
 *                          and "fired 0|1": whether allocation n came.
 *
 * Not part of the library.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mimidfe.h"

void *mfe_test_malloc(size_t size);
void *mfe_test_calloc(size_t count, size_t size);
void *mfe_test_realloc(void *p, size_t size);

/* Allocations left before the one that fails; -1 when not armed. */
static long countdown = -1;
static int fired;

static int fail_now(void)
{
    if (countdown < 0)
        return 0;
    if (countdown-- > 0)
        return 0;
    fired = 1;
    return 1;
}

void *mfe_test_malloc(size_t size)
{
    return fail_now() ? NULL : malloc(size);
}

void *mfe_test_calloc(size_t count, size_t size)
{
    return fail_now() ? NULL : calloc(count, size);
}

void *mfe_test_realloc(void *p, size_t size)
{
    return fail_now() ? NULL : realloc(p, size);
}

static uint8_t *read_all(size_t *len)
{
    size_t cap = 4096, n = 0, got;
    uint8_t *buf = malloc(cap), *bigger;
    if (!buf)
        exit(2);
    while ((got = fread(buf + n, 1, cap - n, stdin)) > 0) {
        n += got;
        if (n == cap) {
            cap *= 2;
            if (!(bigger = realloc(buf, cap)))
                exit(2);
            buf = bigger;
        }
    }
    *len = n;
    return buf;
}

int main(int argc, char **argv)
{
    size_t len;
    uint8_t *in;
    mfe_conn *c;
    mfe_message *m;
    mfe_decode_error e;
    uint64_t id;
    int rc;

    if (argc != 2) {
        fprintf(stderr, "usage: mfe-allocfail <n>\n");
        return 2;
    }
    in = read_all(&len);
    c = mfe_conn_new();
    if (!c || mfe_conn_hello(c, "test", "one", (const uint8_t *)"tok", 3, &e) != MFE_OK ||
        mfe_conn_load(c, NULL, &id) != MFE_OK || mfe_conn_feed(c, in, len) != MFE_OK)
        return 2;
    countdown = strtol(argv[1], NULL, 10);
    while ((rc = mfe_conn_next(c, &m, &e)) == 1) {
        printf("message %d\n", (int)m->type);
        mfe_message_free(m);
    }
    printf("rc %d\n", rc);
    if (rc < 0) {
        rc = mfe_conn_next(c, &m, &e);
        printf("then %d\n", rc);
        if (rc == 1)
            mfe_message_free(m);
    }
    countdown = -1;
    printf("fired %d\n", fired);
    mfe_conn_free(c);
    free(in);
    return 0;
}
