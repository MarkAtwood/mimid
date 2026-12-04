/* SPDX-License-Identifier: Apache-2.0 */
/*
 * A front end in C against a running agent, the way a libpurple plugin
 * would drive libmimidfe: one non-blocking descriptor, poll(2), and the
 * library fed and drained around it.
 *
 *   MFE_TOKEN=<credential> mfe-live <socket path>
 *
 * It says hello, loads, subscribes from Loaded's number, makes a room,
 * sends a message in it and waits for the message to come back as
 * Changed MessageAdded with its text, printing a line at each step. Exit
 * 0 when it has seen it, 1 on anything else, 2 after 30 s.
 */
#if !defined(_POSIX_C_SOURCE) || _POSIX_C_SOURCE < 200809L
#undef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "mimidfe.h"

#define TEXT "hello from C \xe2\x80\xae"

static char room_key[27], message_key[27];

/* The connection and its socket, freed at exit on every path. */
static mfe_conn *conn;
static int sock = -1;

static void cleanup(void)
{
    mfe_conn_free(conn);
    conn = NULL;
    if (sock >= 0)
        close(sock);
    sock = -1;
}

static void new_key(char out[27])
{
    uint8_t random[10];
    struct timeval tv;
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f || fread(random, 1, sizeof random, f) != sizeof random) {
        fprintf(stderr, "no randomness\n");
        exit(1);
    }
    fclose(f);
    gettimeofday(&tv, NULL);
    mfe_ulid((uint64_t)tv.tv_sec * 1000u + (uint64_t)tv.tv_usec / 1000u, random, out);
}

static void must(int rc, const char *what)
{
    if (rc != MFE_OK) {
        printf("failed %s: %s\n", what, mfe_strerror(rc));
        exit(1);
    }
}

static void send_request(mfe_conn *c, mfe_value *r, const char *what)
{
    mfe_decode_error e;
    int rc = mfe_conn_send(c, r, NULL, NULL, &e);
    if (rc == MFE_EINVAL) {
        char buf[256];
        mfe_decode_error_format(&e, buf, sizeof buf);
        printf("refused %s: %s\n", what, buf);
        exit(1);
    }
    must(rc, what);
}

/* What one message moves the conversation to; returns 1 when done. */
static int step(mfe_conn *c, const mfe_message *m)
{
    static size_t records;
    mfe_value *r;
    const mfe_value *v;

    switch (m->type) {
    case MFE_MSG_AGENT_HELLO:
        printf("hello %s\n", mfe_conn_user(c));
        must(mfe_conn_load(c, NULL, NULL), "load");
        return 0;
    case MFE_MSG_RECORDS:
        records += (size_t)m->records->n;
        return 0;
    case MFE_MSG_LOADED:
        printf("loaded %llu records\n", (unsigned long long)records);
        must(mfe_conn_subscribe(c, m->seq, NULL, NULL), "subscribe");
        return 0;
    case MFE_MSG_ANSWER:
        switch (m->request_op) {
        case MFE_OP_SUBSCRIBE:
            printf("subscribed\n");
            new_key(room_key);
            r = mfe_request_new(MFE_OP_CREATE_ROOM);
            if (!r || mfe_put_textz(r, "key", room_key) != MFE_OK ||
                mfe_put_textz(r, "name", "c-lobby") != MFE_OK ||
                mfe_put_value(r, "invite", mfe_array_new()) != MFE_OK)
                exit(1);
            send_request(c, r, "CreateRoom");
            return 0;
        case MFE_OP_CREATE_ROOM:
            v = mfe_record_key(mfe_get(m->result, "record"));
            if (!mfe_text_eq(v, room_key)) {
                printf("CreateRoom answered another room\n");
                return -1;
            }
            printf("room made\n");
            new_key(message_key);
            r = mfe_request_new(MFE_OP_SEND);
            if (!r || mfe_put_textz(r, "key", message_key) != MFE_OK ||
                mfe_put_textz(r, "room", room_key) != MFE_OK ||
                mfe_put_textz(r, "text", TEXT) != MFE_OK)
                exit(1);
            send_request(c, r, "Send");
            return 0;
        case MFE_OP_SEND:
            v = mfe_record_key(mfe_get(m->result, "record"));
            printf("sent %s\n", mfe_text_eq(v, message_key) ? "ok" : "another key");
            return 0;
        default:
            return 0;
        }
    case MFE_MSG_CHANGED:
        if (m->change == MFE_CHANGE_MESSAGE_ADDED && mfe_text_eq(m->key, message_key)) {
            bool body = mfe_text_eq(mfe_get(m->record, "body"), TEXT);
            bool room = mfe_text_eq(mfe_get(m->record, "room"), room_key);
            bool ext = mfe_get(m->record, "ext") != NULL;
            printf("changed MessageAdded body %s room %s ext %s\n", body ? "ok" : "wrong",
                   room ? "ok" : "wrong", ext ? "present" : "absent");
            return body && room && !ext ? 1 : -1;
        }
        return 0;
    case MFE_MSG_ERROR:
        printf("error %s for %s\n", mfe_error_code_name(m->code),
               m->request_op ? mfe_op_name(m->request_op) : "the hello");
        return -1;
    default:
        return 0;
    }
}

int main(int argc, char **argv)
{
    struct sockaddr_un addr;
    const char *token = getenv("MFE_TOKEN");
    mfe_conn *c;
    mfe_decode_error e;
    time_t start = time(NULL);
    int fd, flags, done = 0;

    atexit(cleanup);

    if (argc != 2 || !token || strlen(argv[1]) >= sizeof addr.sun_path) {
        fprintf(stderr, "usage: MFE_TOKEN=... mfe-live <socket>\n");
        return 1;
    }
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, argv[1]);
    sock = fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        printf("connect: %s\n", strerror(errno));
        return 1;
    }
    /* Non-blocking from here: the library never waits. */
    flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0)
        return 1;

    conn = c = mfe_conn_new();
    if (!c)
        return 1;
    must(mfe_conn_hello(c, "test-c", "c-1", (const uint8_t *)token, strlen(token), &e),
         "hello");

    while (!done) {
        struct pollfd p;
        mfe_message *m;
        int rc = 0;
        if (time(NULL) - start > 30) {
            printf("timed out\n");
            return 2;
        }
        p.fd = fd;
        p.events = POLLIN | (mfe_conn_want_write(c) ? POLLOUT : 0);
        p.revents = 0;
        if (poll(&p, 1, 1000) < 0 && errno != EINTR)
            return 1;
        if (p.revents & POLLOUT)
            must(mfe_conn_write_fd(c, fd), "write");
        if (p.revents & (POLLIN | POLLHUP)) {
            rc = mfe_conn_read_fd(c, fd);
            if (rc == MFE_ECLOSED) {
                printf("agent closed\n");
                return 1;
            }
            must(rc, "read");
        }
        while (!done && (rc = mfe_conn_next(c, &m, &e)) == 1) {
            int s = step(c, m);
            mfe_message_free(m);
            if (s < 0)
                return 1;
            done = s;
        }
        if (rc < 0) {
            char buf[256];
            mfe_decode_error_format(&e, buf, sizeof buf);
            printf("protocol error: %s\n", buf);
            return 1;
        }
    }
    printf("done\n");
    return 0;
}
