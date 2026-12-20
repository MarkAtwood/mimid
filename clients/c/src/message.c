/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The messages of versions 1, 2 and 3 (docs/design/agent-frontend-protocol.md
 * §4.3; decision mimid-1wgh.382): decoding both ends' messages as crates/mimid-frontend/src/
 * message.rs does, member by member in its order, so that a frame is
 * refused for the same reason; building requests; and keys.
 */
#include <stdlib.h>
#include <string.h>

#include "internal.h"

/* ---- Names ------------------------------------------------------------ */

static const char *const OP_NAMES[] = {
    NULL, "Load", "Subscribe", "History", "AttachmentLink", "BlobPut",
    "BlobGet", "BlobInfo", "Service", "Login", "ScramStart", "ScramFinish",
    "Ping", "RecordCounts", "CreateRoom", "OpenDirect",
    "ChangeMembers", "SetSubject", "Leave", "ForgetRoom", "HideRoom", "Send",
    "Edit", "Retract", "React", "Unreact", "DeleteMessage", "Ban",
    "SetBanTerms", "Unban", "Kick", "Report", "AddPerson", "RenamePerson",
    "BlockPerson", "ForgetPerson", "SetReadPosition", "ForgetReadPosition",
    "SetMessageExpiry", "MarkRead", "Allow", "Deny", "Consents", "Devices",
    "ForgetDevice", "AcceptInvite", "DeclineInvite", "StartCall",
    "SendCallSignal", "LookupRoom", "JoinCatalogueRoom",
    "ForgetCatalogueRoom", "SetRoomAccess", "CredentialActive",
};
#define OP_COUNT (sizeof OP_NAMES / sizeof OP_NAMES[0])

static const char *const CHANGE_NAMES[] = {
    NULL, "PersonAdded", "PersonChanged", "PersonForgotten", "ClientAdded",
    "ClientChanged", "ClientForgotten", "RoomAdded", "RoomChanged",
    "RoomLeft", "RoomForgotten", "SystemChatAdded", "SystemChatForgotten",
    "CallSignal", "MessageAdded", "MessageChanged", "MessageDeleted",
    "MessageExpired", "BanAdded", "BanChanged", "BanLifted",
    "InvitePending", "InviteGone", "ReadPositionMoved",
    "ReadPositionForgotten", "CatalogueChanged",
};
#define CHANGE_COUNT (sizeof CHANGE_NAMES / sizeof CHANGE_NAMES[0])

static const char *const CODE_NAMES[] = {
    NULL, "badMessage", "unsupportedVersion", "unauthorized", "tooLarge",
    "rateLimited", "serverFail", "invalidArguments", "notFound",
    "notAllowed", "forbidden", "refused", "serverUnavailable", "busy",
};
#define CODE_COUNT (sizeof CODE_NAMES / sizeof CODE_NAMES[0])

static const char *const RECORD_NAMES[] = {
    NULL, "Account", "Room", "Message", "Person", "Client", "Ban",
    "SystemChat", "ReadPosition", "Invite", "Catalogue",
};
#define RECORD_COUNT (sizeof RECORD_NAMES / sizeof RECORD_NAMES[0])

static const char *const DIRECTIONS[] = {NULL, "before", "after"};
static const char *const ROLES[] = {NULL, "admin", "member"};
static const char *const BODY_TYPES[] = {NULL, "text/plain", "text/markdown"};
static const char *const SIGNAL_KINDS[] = {NULL, "offer", "answer", "candidate"};

static const char *name_of(const char *const *names, size_t count, int i)
{
    return i > 0 && (size_t)i < count ? names[i] : NULL;
}

const char *mfe_op_name(mfe_op op) { return name_of(OP_NAMES, OP_COUNT, (int)op); }
const char *mfe_change_name(mfe_change c) { return name_of(CHANGE_NAMES, CHANGE_COUNT, (int)c); }
const char *mfe_error_code_name(mfe_error_code c) { return name_of(CODE_NAMES, CODE_COUNT, (int)c); }
const char *mfe_record_type_name(mfe_record_type t) { return name_of(RECORD_NAMES, RECORD_COUNT, (int)t); }

/* The index of text `v` in names[1..count), or 0. */
static int index_of(const char *const *names, size_t count, const mfe_value *v)
{
    size_t i;
    for (i = 1; i < count; i++) {
        if (mfe_text_eqn(v, names[i], strlen(names[i])))
            return (int)i;
    }
    return 0;
}

mfe_op mfe_op_of(const char *t)
{
    size_t i;
    if (!t)
        return MFE_OP_NONE;
    for (i = 1; i < OP_COUNT; i++) {
        if (strcmp(OP_NAMES[i], t) == 0)
            return (mfe_op)i;
    }
    return MFE_OP_NONE;
}

/* ---- Reading members (crates/mimid-frontend/src/fields.rs) ------------- */

static int fail(mfe_decode_error *e, mfe_error_kind kind, const char *member, uint64_t n)
{
    mfe_err_set(e, kind, member, n);
    return MFE_EPROTO;
}

/* Fields::take: the member's value, marked read, or NULL. */
static mfe_value *take(mfe_value *map, const char *key)
{
    mfe_value *k;
    size_t n = strlen(key);
    for (k = map->first; k; k = k->next->next) {
        if (!(k->flags & MFE_F_TAKEN) && mfe_text_eqn(k, key, n)) {
            k->flags |= MFE_F_TAKEN;
            return k->next;
        }
    }
    return NULL;
}

/* Fields::has: whether the member is there and not read yet. */
static bool has(const mfe_value *map, const char *key)
{
    const mfe_value *k;
    size_t n = strlen(key);
    for (k = map->first; k; k = k->next->next) {
        if (!(k->flags & MFE_F_TAKEN) && mfe_text_eqn(k, key, n))
            return true;
    }
    return false;
}

static size_t untaken(const mfe_value *map)
{
    const mfe_value *k;
    size_t n = 0;
    for (k = map->first; k; k = k->next->next) {
        if (!(k->flags & MFE_F_TAKEN))
            n++;
    }
    return n;
}

typedef struct fields {
    mfe_value *map;
    mfe_decode_error *err;
} fields;

static int of(mfe_decode_error *e, const char *what, mfe_value *v, fields *f)
{
    if (v->type != MFE_MAP)
        return fail(e, MFE_E_NOT_A_MAP, what, 0);
    f->map = v;
    f->err = e;
    return MFE_OK;
}

static int need(fields *f, const char *key, mfe_value **v)
{
    *v = take(f->map, key);
    if (!*v)
        return fail(f->err, MFE_E_MISSING_MEMBER, key, 0);
    return MFE_OK;
}

static int typed(fields *f, const char *key, mfe_value *v, mfe_type type)
{
    if (v->type != type)
        return fail(f->err, MFE_E_WRONG_TYPE, key, 0);
    return MFE_OK;
}

static int check_len(fields *f, const char *key, uint64_t len, uint64_t max)
{
    if (len == 0 || len > max)
        return fail(f->err, MFE_E_BAD_LENGTH, key, max);
    return MFE_OK;
}

/* A required member of `type`. */
static int req(fields *f, const char *key, mfe_type type, mfe_value **v)
{
    int rc = need(f, key, v);
    return rc != MFE_OK ? rc : typed(f, key, *v, type);
}

/* An optional member of `type`; *v is NULL if it is absent. */
static int opt(fields *f, const char *key, mfe_type type, mfe_value **v)
{
    *v = take(f->map, key);
    return *v ? typed(f, key, *v, type) : MFE_OK;
}

static int uint_of(fields *f, const char *key, uint64_t *n)
{
    mfe_value *v;
    int rc = req(f, key, MFE_UINT, &v);
    if (rc == MFE_OK)
        *n = v->n;
    return rc;
}

/* An array of at most MFE_MAX_LIST_LEN items (fields.rs as_list). */
static int list_check(fields *f, const char *key, mfe_value *v)
{
    if (v->type == MFE_ARRAY && v->n > MFE_MAX_LIST_LEN)
        return fail(f->err, MFE_E_TOO_MANY, key, MFE_MAX_LIST_LEN);
    return typed(f, key, v, MFE_ARRAY);
}

/* Each item text, and with `max` not 0, 1 to max octets. */
static int texts_check(fields *f, const char *key, mfe_value *list, uint64_t max)
{
    mfe_value *c;
    int rc;
    for (c = list->first; c; c = c->next) {
        if ((rc = typed(f, key, c, MFE_TEXT)) != MFE_OK)
            return rc;
        if (max && (rc = check_len(f, key, c->n, max)) != MFE_OK)
            return rc;
    }
    return MFE_OK;
}

static int enum_value(fields *f, const char *key, const char *const *names,
                       size_t count, mfe_value *v, int *i)
{
    int rc = typed(f, key, v, MFE_TEXT);
    if (rc != MFE_OK)
        return rc;
    *i = index_of(names, count, v);
    if (!*i) {
        mfe_err_value(f->err, MFE_E_UNKNOWN_VALUE, key, v->bytes, (size_t)v->n);
        return MFE_EPROTO;
    }
    return MFE_OK;
}

static int enum_of(fields *f, const char *key, const char *const *names, size_t count, int *i)
{
    mfe_value *v;
    int rc = req(f, key, MFE_TEXT, &v);
    if (rc != MFE_OK)
        return rc;
    return enum_value(f, key, names, count, v, i);
}

static int opt_enum_of(fields *f, const char *key, const char *const *names,
                       size_t count)
{
    mfe_value *v = take(f->map, key);
    int i;
    return v ? enum_value(f, key, names, count, v, &i) : MFE_OK;
}

/* ---- Requests (message.rs Op::read) ----------------------------------- */

enum kind {
    K_END = 0,
    K_UINT, K_OPT_UINT, K_TEXT, K_OPT_TEXT, K_KEY, K_OPT_KEY, K_OPT_BYTES,
    K_BYTES_1_TO, /* bytes of 1 to max octets */
    K_BYTES_0_TO, /* bytes, then more than max refused (BlobPut data) */
    K_BOOL, K_OPT_BOOL,
    K_TEXTS, K_OPT_TEXTS,
    K_TEXTS_NONEMPTY, /* Kick users */
    K_KEYS_NONEMPTY,  /* Report messages */
    K_ENUM, K_OPT_ENUM,
    K_U8,             /* Report reason */
    K_INT,            /* CredentialActive credential: major type 0 or 1 */
    K_ROLES, K_FILES, K_EXPIRY, K_TOPIC
};

typedef struct member {
    enum kind kind;
    const char *key;
    uint32_t max;
    const char *const *names;
    size_t count;
} member;

#define END {K_END, NULL, 0, NULL, 0}
#define M(k, key) {k, key, 0, NULL, 0}
#define MAX(k, key, max) {k, key, max, NULL, 0}
#define ENUM(key, names) {K_ENUM, key, 0, names, sizeof names / sizeof names[0]}
#define OPT_ENUM(key, names) {K_OPT_ENUM, key, 0, names, sizeof names / sizeof names[0]}

static const member S_NONE[] = {END};
static const member S_SUBSCRIBE[] = {M(K_UINT, "from"), END};
static const member S_HISTORY[] = {
    M(K_KEY, "room"), M(K_OPT_KEY, "message"), M(K_OPT_UINT, "time"),
    ENUM("direction", DIRECTIONS), M(K_UINT, "limit"), END};
static const member S_ATTACHMENT_LINK[] = {
    M(K_KEY, "message"), M(K_KEY, "blobId"), M(K_UINT, "lifetime"), END};
static const member S_BLOB_PUT[] = {
    M(K_OPT_UINT, "upload"), MAX(K_BYTES_0_TO, "data", MFE_BLOB_CHUNK_LEN),
    M(K_BOOL, "last"), END};
static const member S_BLOB_GET[] = {M(K_KEY, "blobId"), M(K_UINT, "offset"), END};
static const member S_BLOB_INFO[] = {M(K_KEY, "blobId"), END};
static const member S_SERVICE[] = {M(K_TEXT, "text"), END};
static const member S_LOGIN[] = {
    MAX(K_BYTES_1_TO, "secret", MFE_MAX_SECRET_LEN), M(K_OPT_TEXT, "source"), END};
static const member S_SCRAM_START[] = {
    MAX(K_BYTES_1_TO, "clientFirst", MFE_MAX_SCRAM_LEN), M(K_OPT_TEXT, "source"), END};
static const member S_SCRAM_FINISH[] = {
    M(K_UINT, "session"), MAX(K_BYTES_1_TO, "clientFinal", MFE_MAX_SCRAM_LEN), END};
static const member S_CREATE_ROOM[] = {
    M(K_KEY, "key"), M(K_TEXT, "name"), M(K_TEXTS, "invite"),
    M(K_OPT_BOOL, "discoverable"), M(K_OPT_BOOL, "openJoin"), END};
static const member S_OPEN_DIRECT[] = {M(K_KEY, "key"), M(K_TEXT, "user"), END};
static const member S_CHANGE_MEMBERS[] = {
    M(K_KEY, "room"), M(K_OPT_TEXTS, "invite"), M(K_OPT_TEXTS, "remove"),
    M(K_ROLES, "roles"), M(K_OPT_BOOL, "leave"), END};
static const member S_SET_SUBJECT[] = {M(K_KEY, "room"), M(K_TEXT, "subject"), END};
static const member S_ROOM[] = {M(K_KEY, "room"), END};
static const member S_SEND[] = {
    M(K_KEY, "key"), M(K_KEY, "room"), M(K_TEXT, "text"),
    OPT_ENUM("bodyType", BODY_TYPES), M(K_FILES, "files"),
    M(K_EXPIRY, "expiry"), M(K_OPT_KEY, "inReplyTo"),
    M(K_OPT_BYTES, "inReplyToVersion"), M(K_TOPIC, "topic"), END};
static const member S_EDIT[] = {
    M(K_KEY, "message"), M(K_TEXT, "text"), ENUM("bodyType", BODY_TYPES), END};
static const member S_MESSAGE[] = {M(K_KEY, "message"), END};
static const member S_REACT[] = {
    M(K_KEY, "key"), M(K_KEY, "message"), M(K_OPT_BYTES, "version"),
    M(K_TEXT, "reaction"), END};
static const member S_UNREACT[] = {M(K_KEY, "message"), M(K_TEXT, "reaction"), END};
static const member S_BAN[] = {
    M(K_KEY, "key"), M(K_KEY, "room"), M(K_TEXT, "user"), M(K_OPT_TEXT, "reason"),
    M(K_OPT_UINT, "expiresAt"), END};
static const member S_SET_BAN_TERMS[] = {
    M(K_KEY, "ban"), M(K_OPT_TEXT, "reason"), M(K_OPT_UINT, "expiresAt"), END};
static const member S_UNBAN[] = {M(K_KEY, "ban"), END};
static const member S_KICK[] = {M(K_KEY, "room"), M(K_TEXTS_NONEMPTY, "users"), END};
static const member S_REPORT[] = {
    M(K_KEYS_NONEMPTY, "messages"), M(K_U8, "reason"), M(K_TEXT, "note"), END};
static const member S_ADD_PERSON[] = {
    M(K_KEY, "key"), M(K_TEXT, "user"), M(K_OPT_TEXT, "displayName"), END};
static const member S_RENAME_PERSON[] = {
    M(K_KEY, "person"), M(K_OPT_TEXT, "displayName"), END};
static const member S_BLOCK_PERSON[] = {M(K_KEY, "person"), M(K_BOOL, "blocked"), END};
static const member S_PERSON[] = {M(K_KEY, "person"), END};
static const member S_SET_READ_POSITION[] = {
    M(K_KEY, "key"), M(K_KEY, "room"), M(K_OPT_KEY, "message"), M(K_OPT_UINT, "at"), END};
static const member S_KEY[] = {M(K_KEY, "key"), END};
static const member S_SET_MESSAGE_EXPIRY[] = {M(K_KEY, "room"), M(K_OPT_UINT, "seconds"), END};
static const member S_MARK_READ[] = {M(K_KEY, "message"), M(K_UINT, "at"), END};
static const member S_USER[] = {M(K_TEXT, "user"), END};
static const member S_FORGET_DEVICE[] = {M(K_TEXT, "device"), END};
static const member S_NUMBER[] = {M(K_UINT, "number"), END};
static const member S_START_CALL[] = {
    M(K_KEY, "key"), M(K_KEY, "parent"), M(K_OPT_TEXTS, "among"), END};
static const member S_SEND_CALL_SIGNAL[] = {
    M(K_KEY, "room"), ENUM("kind", SIGNAL_KINDS), M(K_TEXT, "sdp"), END};
static const member S_LOOKUP_ROOM[] = {M(K_TEXT, "uri"), M(K_OPT_BOOL, "again"), END};
static const member S_URI[] = {M(K_TEXT, "uri"), END};
static const member S_SET_ROOM_ACCESS[] = {
    M(K_KEY, "room"), M(K_OPT_BOOL, "discoverable"), M(K_OPT_BOOL, "openJoin"), END};
static const member S_CREDENTIAL_ACTIVE[] = {M(K_INT, "credential"), END};

/* Indexed by mfe_op. */
static const member *const SPECS[] = {
    NULL, S_NONE, S_SUBSCRIBE, S_HISTORY, S_ATTACHMENT_LINK, S_BLOB_PUT,
    S_BLOB_GET, S_BLOB_INFO, S_SERVICE, S_LOGIN, S_SCRAM_START,
    S_SCRAM_FINISH, S_NONE /* Ping */,
    S_NONE /* RecordCounts */, S_CREATE_ROOM, S_OPEN_DIRECT,
    S_CHANGE_MEMBERS, S_SET_SUBJECT, S_ROOM /* Leave */,
    S_ROOM /* ForgetRoom */, S_ROOM /* HideRoom */, S_SEND, S_EDIT,
    S_MESSAGE /* Retract */, S_REACT, S_UNREACT, S_MESSAGE /* DeleteMessage */,
    S_BAN, S_SET_BAN_TERMS, S_UNBAN, S_KICK, S_REPORT, S_ADD_PERSON,
    S_RENAME_PERSON, S_BLOCK_PERSON, S_PERSON /* ForgetPerson */,
    S_SET_READ_POSITION, S_KEY /* ForgetReadPosition */,
    S_SET_MESSAGE_EXPIRY, S_MARK_READ, S_USER /* Allow */, S_USER /* Deny */,
    S_NONE /* Consents */, S_NONE /* Devices */, S_FORGET_DEVICE,
    S_NUMBER /* AcceptInvite */, S_NUMBER /* DeclineInvite */, S_START_CALL,
    S_SEND_CALL_SIGNAL, S_LOOKUP_ROOM, S_URI /* JoinCatalogueRoom */,
    S_URI /* ForgetCatalogueRoom */, S_SET_ROOM_ACCESS, S_CREDENTIAL_ACTIVE,
};

/* RoleChange::read, OutgoingFile::read, MessageExpiry::read. */
static int role_change(mfe_decode_error *e, mfe_value *v)
{
    fields f;
    mfe_value *t;
    int i, rc;
    if ((rc = of(e, "roles", v, &f)) != MFE_OK)
        return rc;
    if ((rc = req(&f, "user", MFE_TEXT, &t)) != MFE_OK)
        return rc;
    return enum_of(&f, "role", ROLES, sizeof ROLES / sizeof ROLES[0], &i);
}

static int outgoing_file(mfe_decode_error *e, mfe_value *v)
{
    fields f;
    mfe_value *t;
    int rc;
    if ((rc = of(e, "files", v, &f)) != MFE_OK)
        return rc;
    if ((rc = req(&f, "blobId", MFE_TEXT, &t)) != MFE_OK ||
        (rc = check_len(&f, "blobId", t->n, MFE_MAX_KEY_LEN)) != MFE_OK)
        return rc;
    if ((rc = req(&f, "mediaType", MFE_TEXT, &t)) != MFE_OK)
        return rc;
    return req(&f, "fileName", MFE_TEXT, &t);
}

static int message_expiry(mfe_decode_error *e, mfe_value *v)
{
    fields f;
    mfe_value *t;
    int rc;
    if ((rc = of(e, "expiry", v, &f)) != MFE_OK)
        return rc;
    if ((rc = opt(&f, "senderExpiresAt", MFE_UINT, &t)) != MFE_OK ||
        (rc = opt(&f, "burnOnRead", MFE_BOOL, &t)) != MFE_OK ||
        (rc = opt(&f, "expiresAfterReadSeconds", MFE_UINT, &t)) != MFE_OK)
        return rc;
    if (t && t->n > UINT32_MAX)
        return fail(e, MFE_E_INVALID, "expiresAfterReadSeconds", 0);
    return MFE_OK;
}

static int each(mfe_decode_error *e, mfe_value *list,
                int (*read)(mfe_decode_error *, mfe_value *))
{
    mfe_value *c;
    int rc;
    for (c = list->first; c; c = c->next) {
        if ((rc = read(e, c)) != MFE_OK)
            return rc;
    }
    return MFE_OK;
}

static int read_member(fields *f, const member *m)
{
    mfe_value *v;
    int rc, i;
    switch (m->kind) {
    case K_END:
        return MFE_OK;
    case K_UINT: return req(f, m->key, MFE_UINT, &v);
    case K_OPT_UINT: return opt(f, m->key, MFE_UINT, &v);
    case K_TEXT: return req(f, m->key, MFE_TEXT, &v);
    case K_OPT_TEXT: return opt(f, m->key, MFE_TEXT, &v);
    case K_KEY:
        if ((rc = req(f, m->key, MFE_TEXT, &v)) != MFE_OK)
            return rc;
        return check_len(f, m->key, v->n, MFE_MAX_KEY_LEN);
    case K_OPT_KEY:
        if ((rc = opt(f, m->key, MFE_TEXT, &v)) != MFE_OK || !v)
            return rc;
        return check_len(f, m->key, v->n, MFE_MAX_KEY_LEN);
    case K_OPT_BYTES: return opt(f, m->key, MFE_BYTES, &v);
    case K_BYTES_1_TO:
        if ((rc = req(f, m->key, MFE_BYTES, &v)) != MFE_OK)
            return rc;
        return check_len(f, m->key, v->n, m->max);
    case K_BYTES_0_TO:
        if ((rc = req(f, m->key, MFE_BYTES, &v)) != MFE_OK)
            return rc;
        if (v->n > m->max)
            return fail(f->err, MFE_E_BAD_LENGTH, m->key, m->max);
        return MFE_OK;
    case K_BOOL: return req(f, m->key, MFE_BOOL, &v);
    case K_OPT_BOOL: return opt(f, m->key, MFE_BOOL, &v);
    case K_TEXTS:
    case K_TEXTS_NONEMPTY:
    case K_KEYS_NONEMPTY:
        if ((rc = need(f, m->key, &v)) != MFE_OK ||
            (rc = list_check(f, m->key, v)) != MFE_OK ||
            (rc = texts_check(f, m->key, v,
                              m->kind == K_KEYS_NONEMPTY ? MFE_MAX_KEY_LEN : 0)) != MFE_OK)
            return rc;
        if (m->kind != K_TEXTS && v->n == 0)
            return fail(f->err, MFE_E_INVALID, m->key, 0);
        return MFE_OK;
    case K_OPT_TEXTS:
        v = take(f->map, m->key);
        if (!v)
            return MFE_OK;
        if ((rc = list_check(f, m->key, v)) != MFE_OK)
            return rc;
        return texts_check(f, m->key, v, 0);
    case K_ENUM:
        return enum_of(f, m->key, m->names, m->count, &i);
    case K_OPT_ENUM:
        return opt_enum_of(f, m->key, m->names, m->count);
    case K_U8:
        if ((rc = req(f, m->key, MFE_UINT, &v)) != MFE_OK)
            return rc;
        if (v->n > 255)
            return fail(f->err, MFE_E_INVALID, m->key, 0);
        return MFE_OK;
    case K_INT: {
        /* fields.rs Fields::int: the type first, then the range. */
        int64_t n;
        if ((rc = need(f, m->key, &v)) != MFE_OK)
            return rc;
        if (v->type != MFE_UINT && v->type != MFE_NINT)
            return fail(f->err, MFE_E_WRONG_TYPE, m->key, 0);
        if (!mfe_as_int(v, &n))
            return fail(f->err, MFE_E_INVALID, m->key, 0);
        return MFE_OK;
    }
    case K_ROLES:
    case K_FILES:
        v = take(f->map, m->key);
        if (!v)
            return MFE_OK;
        if ((rc = list_check(f, m->key, v)) != MFE_OK)
            return rc;
        return each(f->err, v, m->kind == K_ROLES ? role_change : outgoing_file);
    case K_EXPIRY:
        v = take(f->map, m->key);
        return v ? message_expiry(f->err, v) : MFE_OK;
    case K_TOPIC:
        v = take(f->map, m->key);
        if (!v || v->type == MFE_NULL)
            return MFE_OK;
        return typed(f, m->key, v, MFE_TEXT);
    }
    return MFE_OK;
}

static int read_op(fields *f, mfe_op op)
{
    const member *m;
    int rc;
    for (m = SPECS[op]; m->kind != K_END; m++) {
        if ((rc = read_member(f, m)) != MFE_OK)
            return rc;
    }
    if (op == MFE_OP_HISTORY) {
        /* Both were taken above; look again, marks and all. */
        const mfe_value *k;
        int both = 0;
        for (k = f->map->first; k; k = k->next->next) {
            if ((k->flags & MFE_F_TAKEN) &&
                (mfe_text_eq(k, "message") || mfe_text_eq(k, "time")))
                both++;
        }
        if (both == 2)
            return fail(f->err, MFE_E_INVALID, "History names a message and a time", 0);
    }
    return MFE_OK;
}

/* ---- Record images (payload.rs RecordImage::new) ---------------------- */

static size_t depth(const mfe_value *v)
{
    const mfe_value *c;
    size_t most = 0, d;
    if (v->type != MFE_ARRAY && v->type != MFE_MAP)
        return 0;
    for (c = v->first; c; c = c->next) {
        d = depth(c);
        if (d > most)
            most = d;
    }
    return 1 + most;
}

static bool has_bytes(const mfe_value *v)
{
    const mfe_value *c;
    if (v->type == MFE_BYTES)
        return true;
    for (c = v->first; c; c = c->next) {
        if (has_bytes(c))
            return true;
    }
    return false;
}

static int record_image(mfe_decode_error *e, const mfe_value *v)
{
    if (v->type != MFE_MAP)
        return fail(e, MFE_E_NOT_A_RECORD_IMAGE, "not a map", 0);
    if (mfe_get(v, "ext"))
        return fail(e, MFE_E_NOT_A_RECORD_IMAGE, "has ext", 0);
    if (has_bytes(v))
        return fail(e, MFE_E_NOT_A_RECORD_IMAGE, "holds a byte string", 0);
    if (depth(v) > MFE_MAX_RECORD_DEPTH)
        return fail(e, MFE_E_NOT_A_RECORD_IMAGE, "nests too deep", 0);
    /* A map key that is not text the CBOR reader refuses already. */
    return MFE_OK;
}

/* ---- Stubs (message.rs RecordStub::read_rest) -------------------------- */

/* A stub's members after its `type` (decision mimid-1wgh.275 item 4):
 * `tooLarge`, which must be true; no `record`; `key`, `size`, `room`. */
static int stub_rest(fields *f)
{
    mfe_value *v;
    int rc;
    if ((rc = req(f, "tooLarge", MFE_BOOL, &v)) != MFE_OK)
        return rc;
    if (!v->n)
        return fail(f->err, MFE_E_INVALID, "tooLarge", 0);
    if (take(f->map, "record"))
        return fail(f->err, MFE_E_INVALID, "record", 0);
    if ((rc = req(f, "key", MFE_TEXT, &v)) != MFE_OK ||
        (rc = check_len(f, "key", v->n, MFE_MAX_KEY_LEN)) != MFE_OK ||
        (rc = req(f, "size", MFE_UINT, &v)) != MFE_OK ||
        (rc = opt(f, "room", MFE_TEXT, &v)) != MFE_OK)
        return rc;
    return v ? check_len(f, "room", v->n, MFE_MAX_KEY_LEN) : MFE_OK;
}

/* ---- Agent messages (message.rs AgentMessage::decode) ------------------ */

/* Changed's change and its members (Change::read). */
static int read_change(fields *f, mfe_message *m)
{
    mfe_value *name, *v;
    int i, rc;
    if ((rc = req(f, "change", MFE_TEXT, &name)) != MFE_OK)
        return rc;
    i = index_of(CHANGE_NAMES, CHANGE_COUNT, name);
    m->change = (mfe_change)i;
    switch (m->change) {
    case MFE_CHANGE_ROOM_FORGOTTEN:
    case MFE_CHANGE_SYSTEM_CHAT_FORGOTTEN:
    case MFE_CHANGE_CALL_SIGNAL:
    case MFE_CHANGE_INVITE_PENDING:
    case MFE_CHANGE_INVITE_GONE:
    case MFE_CHANGE_CATALOGUE_CHANGED:
    case MFE_CHANGE_NONE:
        break;
    default:
        if ((rc = req(f, "key", MFE_TEXT, &v)) != MFE_OK ||
            (rc = check_len(f, "key", v->n, MFE_MAX_KEY_LEN)) != MFE_OK)
            return rc;
        m->key = v;
        return MFE_OK;
    }
    switch (m->change) {
    case MFE_CHANGE_ROOM_FORGOTTEN:
    case MFE_CHANGE_SYSTEM_CHAT_FORGOTTEN: {
        static const char *const room[] = {"messages", "bans", NULL};
        static const char *const chat[] = {"messages", NULL};
        const char *const *k;
        if ((rc = req(f, "key", MFE_TEXT, &v)) != MFE_OK ||
            (rc = check_len(f, "key", v->n, MFE_MAX_KEY_LEN)) != MFE_OK)
            return rc;
        m->key = v;
        if (m->change == MFE_CHANGE_SYSTEM_CHAT_FORGOTTEN) {
            if ((rc = req(f, "contact", MFE_TEXT, &v)) != MFE_OK ||
                (rc = check_len(f, "contact", v->n, MFE_MAX_KEY_LEN)) != MFE_OK)
                return rc;
        }
        /* Arrays of keys of any length: the frame alone bounds them. */
        for (k = m->change == MFE_CHANGE_ROOM_FORGOTTEN ? room : chat; *k; k++) {
            if ((rc = req(f, *k, MFE_ARRAY, &v)) != MFE_OK ||
                (rc = texts_check(f, *k, v, MFE_MAX_KEY_LEN)) != MFE_OK)
                return rc;
        }
        return MFE_OK;
    }
    case MFE_CHANGE_CALL_SIGNAL:
        if ((rc = req(f, "room", MFE_TEXT, &v)) != MFE_OK ||
            (rc = check_len(f, "room", v->n, MFE_MAX_KEY_LEN)) != MFE_OK)
            return rc;
        m->key = v;
        if ((rc = req(f, "sender", MFE_TEXT, &v)) != MFE_OK ||
            (rc = enum_of(f, "kind", SIGNAL_KINDS,
                          sizeof SIGNAL_KINDS / sizeof SIGNAL_KINDS[0], &i)) != MFE_OK)
            return rc;
        return req(f, "sdp", MFE_TEXT, &v);
    case MFE_CHANGE_INVITE_PENDING:
    case MFE_CHANGE_INVITE_GONE:
        return req(f, "number", MFE_UINT, &v);
    case MFE_CHANGE_CATALOGUE_CHANGED:
        /* A room URI, bounded by the frame only (decision
         * mimid-1wgh.345 item 3). */
        if ((rc = req(f, "uri", MFE_TEXT, &v)) != MFE_OK)
            return rc;
        m->key = v;
        return MFE_OK;
    default:
        mfe_err_value(f->err, MFE_E_UNKNOWN_VALUE, "change", name->bytes, (size_t)name->n);
        return MFE_EPROTO;
    }
}

static int read_agent(fields *f, const mfe_value *t, mfe_message *m)
{
    mfe_decode_error *e = f->err;
    mfe_value *v;
    int rc, i;

    if (mfe_text_eq(t, "AgentHello")) {
        m->type = MFE_MSG_AGENT_HELLO;
        if ((rc = uint_of(f, "v", &m->v)) != MFE_OK)
            return rc;
        if (m->v < MFE_OLDEST_VERSION || m->v > MFE_VERSION)
            return fail(e, MFE_E_UNKNOWN_VERSION, NULL, m->v);
        if ((rc = req(f, "boot", MFE_BYTES, &v)) != MFE_OK)
            return rc;
        if (v->n != MFE_BOOT_LEN)
            return fail(e, MFE_E_BAD_LENGTH, "boot", MFE_BOOT_LEN);
        m->boot = v->bytes;
        if ((rc = req(f, "user", MFE_TEXT, &v)) != MFE_OK)
            return rc;
        m->user = v;
        return MFE_OK;
    }
    if (mfe_text_eq(t, "Changed")) {
        m->type = MFE_MSG_CHANGED;
        if ((rc = uint_of(f, "seq", &m->seq)) != MFE_OK ||
            (rc = read_change(f, m)) != MFE_OK)
            return rc;
        v = take(f->map, "record");
        if (v && (rc = record_image(e, v)) != MFE_OK)
            return rc;
        m->record = v;
        v = take(f->map, "stub");
        if (v) {
            fields s;
            if (m->record)
                return fail(e, MFE_E_INVALID, "stub", 0);
            if ((rc = of(e, "stub", v, &s)) != MFE_OK ||
                (rc = enum_of(&s, "type", RECORD_NAMES, RECORD_COUNT, &i)) != MFE_OK ||
                (rc = stub_rest(&s)) != MFE_OK)
                return rc;
        }
        m->stub = v;
        return MFE_OK;
    }
    if (mfe_text_eq(t, "CredentialRevoked")) {
        m->type = MFE_MSG_CREDENTIAL_REVOKED;
        if ((rc = need(f, "credential", &v)) != MFE_OK)
            return rc;
        if (v->type != MFE_UINT && v->type != MFE_NINT)
            return fail(e, MFE_E_WRONG_TYPE, "credential", 0);
        if (!mfe_as_int(v, &m->credential))
            return fail(e, MFE_E_INVALID, "credential", 0);
        return MFE_OK;
    }
    if (mfe_text_eq(t, "Error")) {
        m->type = MFE_MSG_ERROR;
        if ((rc = opt(f, "id", MFE_UINT, &v)) != MFE_OK)
            return rc;
        if (v) {
            m->has_id = e->has_id = true;
            m->id = e->id = v->n;
        }
        if ((rc = enum_of(f, "code", CODE_NAMES, CODE_COUNT, &i)) != MFE_OK)
            return rc;
        m->code = (mfe_error_code)i;
        if ((rc = opt(f, "text", MFE_TEXT, &v)) != MFE_OK)
            return rc;
        m->text = v;
        /* message.rs ErrorMessage::read (decision mimid-1wgh.348):
         * `capability` with notAllowed only, `hub` true with refused
         * only. */
        if (has(f->map, "capability")) {
            if (m->code != MFE_CODE_NOT_ALLOWED)
                return fail(e, MFE_E_INVALID, "capability", 0);
            if ((rc = req(f, "capability", MFE_TEXT, &v)) != MFE_OK ||
                (rc = check_len(f, "capability", v->n, MFE_MAX_CAPABILITY_LEN)) != MFE_OK)
                return rc;
            m->capability = v;
        }
        if ((rc = opt(f, "hub", MFE_BOOL, &v)) != MFE_OK)
            return rc;
        if (v) {
            if (!v->n || m->code != MFE_CODE_REFUSED)
                return fail(e, MFE_E_INVALID, "hub", 0);
            m->hub = true;
        }
        return MFE_OK;
    }
    if (mfe_text_eq(t, "Records") || mfe_text_eq(t, "Loaded") ||
        mfe_text_eq(t, "TooOld") || mfe_text_eq(t, "Answer")) {
        if ((rc = uint_of(f, "id", &m->id)) != MFE_OK)
            return rc;
        m->has_id = e->has_id = true;
        e->id = m->id;
        if (mfe_text_eq(t, "Records")) {
            mfe_value *c;
            m->type = MFE_MSG_RECORDS;
            if ((rc = req(f, "records", MFE_ARRAY, &v)) != MFE_OK)
                return rc;
            for (c = v->first; c; c = c->next) {
                fields r;
                mfe_value *image;
                if ((rc = of(e, "records", c, &r)) != MFE_OK ||
                    (rc = enum_of(&r, "type", RECORD_NAMES, RECORD_COUNT, &i)) != MFE_OK)
                    return rc;
                /* RecordEntry::read: a stub if it has `tooLarge`. */
                if (has(r.map, "tooLarge")) {
                    if ((rc = stub_rest(&r)) != MFE_OK)
                        return rc;
                } else if ((rc = need(&r, "record", &image)) != MFE_OK ||
                           (rc = record_image(e, image)) != MFE_OK) {
                    return rc;
                }
            }
            m->records = v;
        } else if (mfe_text_eq(t, "Loaded")) {
            m->type = MFE_MSG_LOADED;
            if ((rc = uint_of(f, "seq", &m->seq)) != MFE_OK)
                return rc;
        } else if (mfe_text_eq(t, "TooOld")) {
            m->type = MFE_MSG_TOO_OLD;
        } else {
            m->type = MFE_MSG_ANSWER;
            m->result = take(f->map, "result");
        }
        return MFE_OK;
    }
    mfe_err_value(e, MFE_E_UNKNOWN_TYPE, NULL, t->bytes, (size_t)t->n);
    return MFE_EPROTO;
}

/* ---- Front-end messages (message.rs FrontEndMessage::decode) ----------- */

static int read_front_end(fields *f, const mfe_value *t, mfe_message *m)
{
    mfe_decode_error *e = f->err;
    mfe_value *v;
    size_t i;
    int rc;

    if (mfe_text_eq(t, "FrontEndHello")) {
        m->type = MFE_MSG_FRONT_END_HELLO;
        if ((rc = uint_of(f, "v", &m->v)) != MFE_OK)
            return rc;
        if (m->v < MFE_OLDEST_VERSION || m->v > MFE_VERSION)
            return fail(e, MFE_E_UNKNOWN_VERSION, NULL, m->v);
        if ((rc = req(f, "frontEnd", MFE_TEXT, &v)) != MFE_OK ||
            (rc = check_len(f, "frontEnd", v->n, MFE_MAX_FRONT_END_LEN)) != MFE_OK ||
            (rc = req(f, "instance", MFE_TEXT, &v)) != MFE_OK ||
            (rc = check_len(f, "instance", v->n, MFE_MAX_INSTANCE_LEN)) != MFE_OK ||
            (rc = req(f, "credential", MFE_BYTES, &v)) != MFE_OK ||
            (rc = check_len(f, "credential", v->n, MFE_MAX_SECRET_LEN)) != MFE_OK)
            return rc;
        return MFE_OK;
    }
    if ((rc = opt(f, "id", MFE_UINT, &v)) != MFE_OK)
        return rc;
    if (v) {
        m->has_id = e->has_id = true;
        m->id = e->id = v->n;
    }
    for (i = 1; i < OP_COUNT; i++) {
        if (mfe_text_eq(t, OP_NAMES[i]))
            break;
    }
    if (i == OP_COUNT) {
        mfe_err_value(e, MFE_E_UNKNOWN_TYPE, NULL, t->bytes, (size_t)t->n);
        return MFE_EPROTO;
    }
    if (!m->has_id)
        return fail(e, MFE_E_MISSING_MEMBER, "id", 0);
    m->type = MFE_MSG_REQUEST;
    m->op = (mfe_op)i;
    return read_op(f, m->op);
}

/* ---- Decoding a frame body -------------------------------------------- */

typedef struct priv {
    mfe_arena arena;
    uint8_t *body;
    size_t body_len;
} priv;

void mfe_message_free(mfe_message *m)
{
    priv *p;
    if (!m)
        return;
    p = m->priv_;
    if (p) {
        mfe_arena_free(&p->arena);
        /* A decoded body may hold a credential: FrontEndHello's, or a
         * login request's. The arena's strings point into it, so it goes
         * after the arena. */
        mfe_zero(p->body, p->body_len);
        free(p->body);
        free(p);
    }
    free(m);
}

static int decode(const uint8_t *body, size_t len, mfe_message **out,
                  mfe_decode_error *err, bool agent)
{
    mfe_decode_error scratch;
    mfe_message *m;
    priv *p;
    mfe_value *root, *t;
    fields f;
    int rc;

    if (!err)
        err = &scratch;
    memset(err, 0, sizeof *err);
    if (!out || (len && !body))
        return MFE_EINVAL;
    *out = NULL;
    if (len > MFE_MAX_FRAME_LEN)
        return fail(err, MFE_E_TOO_LARGE, NULL, len);
    m = calloc(1, sizeof *m);
    p = calloc(1, sizeof *p);
    if (!m || !p) {
        free(m);
        free(p);
        return MFE_ENOMEM;
    }
    m->priv_ = p;
    p->body = malloc(len ? len : 1);
    if (!p->body) {
        mfe_message_free(m);
        return MFE_ENOMEM;
    }
    p->body_len = len;
    if (len)
        memcpy(p->body, body, len);
    rc = mfe_read_item(p->body, len, &p->arena, &root, err);
    if (rc == MFE_OK && !mfe_keys_sorted(root))
        rc = fail(err, MFE_E_NOT_CANONICAL, NULL, 0);
    if (rc == MFE_OK)
        rc = of(err, "the frame", root, &f);
    if (rc == MFE_OK)
        rc = req(&f, "t", MFE_TEXT, &t);
    if (rc == MFE_OK)
        rc = agent ? read_agent(&f, t, m) : read_front_end(&f, t, m);
    if (rc != MFE_OK) {
        mfe_message_free(m);
        return rc;
    }
    m->map = root;
    m->extra = untaken(root);
    *out = m;
    return MFE_OK;
}

int mfe_decode_agent(const uint8_t *body, size_t len, mfe_message **out,
                     mfe_decode_error *err)
{
    return decode(body, len, out, err, true);
}

int mfe_decode_front_end(const uint8_t *body, size_t len, mfe_message **out,
                         mfe_decode_error *err)
{
    return decode(body, len, out, err, false);
}

bool mfe_record_entry(const mfe_value *entry, mfe_record_type *type,
                      const mfe_value **image)
{
    const mfe_value *t = mfe_get(entry, "type");
    const mfe_value *r = mfe_get(entry, "record");
    int i = index_of(RECORD_NAMES, RECORD_COUNT, t);
    if (!i || !r || r->type != MFE_MAP)
        return false;
    if (type)
        *type = (mfe_record_type)i;
    if (image)
        *image = r;
    return true;
}

bool mfe_stub_entry(const mfe_value *entry, mfe_record_stub *stub)
{
    const mfe_value *t, *too_large, *key, *size, *room;
    int i;
    if (!entry || entry->type != MFE_MAP)
        return false;
    t = mfe_get(entry, "type");
    too_large = mfe_get(entry, "tooLarge");
    key = mfe_get(entry, "key");
    size = mfe_get(entry, "size");
    room = mfe_get(entry, "room");
    if (!t || t->type != MFE_TEXT || !too_large || too_large->type != MFE_BOOL ||
        !too_large->n || !key || key->type != MFE_TEXT || !size ||
        size->type != MFE_UINT || (room && room->type != MFE_TEXT))
        return false;
    i = index_of(RECORD_NAMES, RECORD_COUNT, t);
    if (!i)
        return false;
    if (stub) {
        stub->type = (mfe_record_type)i;
        stub->key = key;
        stub->size = size->n;
        stub->room = room;
    }
    return true;
}

/* ---- Results (result.rs) ---------------------------------------------- */

/* Marks every key of `map` unread again, so that a result can be read
 * more than once: the message decoder never reads a result's members. */
static void untake(mfe_value *map)
{
    mfe_value *k;
    for (k = map->first; k; k = k->next->next)
        k->flags &= ~MFE_F_TAKEN;
}

/* result.rs HistoryPage::from_payload: `messages`, each a record image or
 * (a map with `tooLarge`) a stub (HistoryEntry::read; decision
 * mimid-1wgh.346), then `more`. A stub's `type` must be "Message",
 * checked before its other members (decision mimid-1wgh.346 item 2). */
static int history_page(fields *f, mfe_value **messages, mfe_value **more)
{
    mfe_value *c;
    int rc, i;
    if ((rc = req(f, "messages", MFE_ARRAY, messages)) != MFE_OK)
        return rc;
    for (c = (*messages)->first; c; c = c->next) {
        if (c->type == MFE_MAP)
            untake(c);
        if (c->type == MFE_MAP && has(c, "tooLarge")) {
            fields s;
            rc = of(f->err, "messages", c, &s);
            if (rc == MFE_OK)
                rc = enum_of(&s, "type", RECORD_NAMES, RECORD_COUNT, &i);
            if (rc == MFE_OK && i != MFE_RECORD_MESSAGE)
                rc = fail(f->err, MFE_E_INVALID, "type", 0);
            if (rc == MFE_OK)
                rc = stub_rest(&s);
            untake(c);
        } else {
            rc = record_image(f->err, c);
        }
        if (rc != MFE_OK)
            return rc;
    }
    return req(f, "more", MFE_BOOL, more);
}

int mfe_history_page(const mfe_value *result, const mfe_value **messages,
                     bool *more, mfe_decode_error *err)
{
    mfe_decode_error scratch;
    /* The nodes are the library's own, from a decoded message or the
     * builder; reading marks keys read, and the marks are cleared again
     * before this returns. */
    mfe_value *map = (mfe_value *)result, *m = NULL, *b = NULL;
    fields f;
    int rc;
    if (!err)
        err = &scratch;
    memset(err, 0, sizeof *err);
    if (!result)
        return MFE_EINVAL;
    rc = of(err, "result", map, &f);
    if (rc == MFE_OK) {
        untake(map);
        rc = history_page(&f, &m, &b);
        untake(map);
    }
    if (rc != MFE_OK)
        return rc;
    if (messages)
        *messages = m;
    if (more)
        *more = b->n != 0;
    return MFE_OK;
}

const mfe_value *mfe_record_key(const mfe_value *image)
{
    const mfe_value *k = mfe_get(image, "key");
    return k && k->type == MFE_TEXT ? k : NULL;
}

/* ---- Building requests ------------------------------------------------- */

mfe_value *mfe_request_new(mfe_op op)
{
    mfe_value *map;
    const char *t = mfe_op_name(op);
    if (!t)
        return NULL;
    map = mfe_map_new();
    if (map && mfe_put_textz(map, "t", t) != MFE_OK) {
        mfe_value_free(map);
        return NULL;
    }
    return map;
}

/* `map` encoded, checked by the front end's decoder to be a message of
 * type `want`, and framed. */
int mfe_checked_frame(const mfe_value *map, mfe_msg_type want, uint8_t **frame,
                      size_t *len, mfe_decode_error *err);

int mfe_checked_frame(const mfe_value *map, mfe_msg_type want, uint8_t **frame,
                      size_t *len, mfe_decode_error *err)
{
    mfe_decode_error scratch;
    mfe_message *m = NULL;
    uint8_t *body, *framed;
    size_t n;
    int rc;

    if (!err)
        err = &scratch;
    memset(err, 0, sizeof *err);
    if ((rc = mfe_encode(map, &body, &n)) != MFE_OK)
        return rc;
    rc = mfe_decode_front_end(body, n, &m, err);
    if (rc == MFE_OK && m->type != want)
        rc = fail(err, MFE_E_UNEXPECTED, "not the message asked for", 0);
    mfe_message_free(m);
    if (rc != MFE_OK) {
        mfe_zero(body, n);
        free(body);
        return rc == MFE_ENOMEM ? rc : MFE_EINVAL;
    }
    framed = malloc(MFE_FRAME_PREFIX_LEN + n);
    if (!framed) {
        mfe_zero(body, n);
        free(body);
        return MFE_ENOMEM;
    }
    framed[0] = (uint8_t)(n >> 24);
    framed[1] = (uint8_t)(n >> 16);
    framed[2] = (uint8_t)(n >> 8);
    framed[3] = (uint8_t)n;
    memcpy(framed + MFE_FRAME_PREFIX_LEN, body, n);
    mfe_zero(body, n);
    free(body);
    *frame = framed;
    *len = MFE_FRAME_PREFIX_LEN + n;
    return MFE_OK;
}

int mfe_request_frame(mfe_value *request, uint64_t id, uint8_t **frame,
                      size_t *len, mfe_decode_error *err)
{
    mfe_value *last = NULL, *c;
    size_t before;
    int rc;

    if (err)
        memset(err, 0, sizeof *err);
    if (!request || request->type != MFE_MAP || !(request->flags & MFE_F_BUILT) ||
        !frame || !len)
        return MFE_EINVAL;
    *frame = NULL;
    *len = 0;
    before = (size_t)request->n;
    for (c = request->first; c; c = c->next)
        last = c;
    if ((rc = mfe_put_uint(request, "id", id)) != MFE_OK)
        return rc;
    rc = mfe_checked_frame(request, MFE_MSG_REQUEST, frame, len, err);
    /* Take the id off again: the request stays the caller's as it was. */
    c = last ? last->next : request->first;
    if (last)
        last->next = NULL;
    else
        request->first = NULL;
    request->n = before;
    mfe_value_free(c->next);
    c->next = NULL;
    mfe_value_free(c);
    return rc;
}

/* ---- Keys -------------------------------------------------------------- */

void mfe_ulid(uint64_t ms, const uint8_t random[10], char out[27])
{
    static const char alphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    uint8_t b[16];
    int i;
    /* 128 bits: 48 of time, big-endian, then 80 of randomness; written
     * as 26 characters of 5 bits each, the first holding the top 3. */
    for (i = 0; i < 6; i++)
        b[i] = (uint8_t)(ms >> (8 * (5 - i)));
    memcpy(b + 6, random, 10);
    for (i = 0; i < 26; i++) {
        /* Character i holds bits [130 - 5(i+1), 130 - 5i) of a 130-bit
         * number whose top two bits are 0. */
        int high = 129 - 5 * i; /* the highest bit of the character */
        int v = 0, k;
        for (k = 0; k < 5; k++) {
            int bit = high - k; /* bit index from the bottom, 0..129 */
            if (bit < 128) {
                int byte = 15 - bit / 8;
                v = (v << 1) | ((b[byte] >> (bit % 8)) & 1);
            } else {
                v <<= 1;
            }
        }
        out[i] = alphabet[v];
    }
    out[26] = '\0';
}
