/* SPDX-License-Identifier: Apache-2.0 */
/* Status strings, and refusals written as the Rust decoder's Debug output
 * writes them, so that the test crate can compare the two directly. */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "internal.h"

const char *mfe_strerror(int status)
{
    switch (status) {
    case MFE_OK: return "success";
    case MFE_ENOMEM: return "out of memory";
    case MFE_EINVAL: return "invalid argument";
    case MFE_EPROTO: return "protocol error";
    case MFE_EBUSY: return "too many requests outstanding";
    case MFE_ECLOSED: return "connection closed";
    case MFE_EIO: return "I/O error";
    case MFE_ESTATE: return "call out of order";
    }
    return "unknown status";
}

void mfe_err_set(mfe_decode_error *e, mfe_error_kind kind, const char *member,
                 uint64_t n)
{
    bool has_id;
    uint64_t id;
    if (!e)
        return;
    /* The id is the caller's to set; keep one already set. */
    has_id = e->has_id;
    id = e->id;
    memset(e, 0, sizeof *e);
    e->kind = kind;
    e->member = member;
    e->n = n;
    e->has_id = has_id;
    e->id = id;
}

void mfe_err_value(mfe_decode_error *e, mfe_error_kind kind,
                   const char *member, const uint8_t *value, size_t len)
{
    if (!e)
        return;
    mfe_err_set(e, kind, member, 0);
    if (len > MFE_ERROR_VALUE_MAX) {
        /* Cut at a character boundary: the value is UTF-8 text. */
        len = MFE_ERROR_VALUE_MAX;
        while (len > 0 && (value[len] & 0xc0) == 0x80)
            len--;
        e->value_cut = true;
    }
    if (len)
        memcpy(e->value, value, len);
    e->value[len] = '\0';
    e->value_len = len;
}

/* A growing write into a fixed buffer, counting what did not fit. */
typedef struct out {
    char *buf;
    size_t size, len;
} out;

static void put(out *o, const char *fmt, ...)
{
    va_list ap;
    int n;
    char *at = o->len < o->size ? o->buf + o->len : NULL;
    size_t room = o->len < o->size ? o->size - o->len : 0;
    va_start(ap, fmt);
    n = vsnprintf(at, room, fmt, ap);
    va_end(ap);
    if (n > 0)
        o->len += (size_t)n;
}

/* A string as Rust's `{:?}` writes it, for ASCII; other octets as they
 * are, which is what Rust does for printable characters. */
static void quoted(out *o, const char *s, size_t len)
{
    size_t i;
    put(o, "\"");
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"': put(o, "\\\""); break;
        case '\\': put(o, "\\\\"); break;
        case '\n': put(o, "\\n"); break;
        case '\r': put(o, "\\r"); break;
        case '\t': put(o, "\\t"); break;
        case 0: put(o, "\\0"); break;
        default:
            if (c < 0x20 || c == 0x7f)
                put(o, "\\u{%x}", c);
            else
                put(o, "%c", c);
        }
    }
    put(o, "\"");
}

static void name(out *o, const char *s)
{
    quoted(o, s ? s : "", s ? strlen(s) : 0);
}

int mfe_decode_error_format(const mfe_decode_error *e, char *buf, size_t size)
{
    out o;
    o.buf = buf;
    o.size = size;
    o.len = 0;
    if (size)
        buf[0] = '\0';
    switch (e->kind) {
    case MFE_E_NONE: put(&o, "None"); break;
    case MFE_E_CBOR_TRUNCATED: put(&o, "Cbor(Truncated)"); break;
    case MFE_E_CBOR_TRAILING_BYTES:
        put(&o, "Cbor(TrailingBytes(%llu))", (unsigned long long)e->n);
        break;
    case MFE_E_CBOR_INDEFINITE: put(&o, "Cbor(Indefinite)"); break;
    case MFE_E_CBOR_NOT_SHORTEST: put(&o, "Cbor(NotShortest)"); break;
    case MFE_E_CBOR_RESERVED: put(&o, "Cbor(Reserved)"); break;
    case MFE_E_CBOR_INVALID_UTF8: put(&o, "Cbor(InvalidUtf8)"); break;
    case MFE_E_CBOR_DUPLICATE_KEY: put(&o, "Cbor(DuplicateKey)"); break;
    case MFE_E_CBOR_UNSUPPORTED:
        put(&o, "Cbor(Unsupported { major: %u, info: %u })", (unsigned)e->major,
            (unsigned)e->info);
        break;
    case MFE_E_CBOR_TOO_DEEP: put(&o, "Cbor(TooDeep)"); break;
    case MFE_E_CBOR_NON_TEXT_KEY: put(&o, "Cbor(NonTextKey)"); break;
    case MFE_E_NOT_CANONICAL: put(&o, "NotCanonical"); break;
    case MFE_E_TOO_LARGE:
    case MFE_E_FRAME_TOO_LARGE:
        put(&o, "TooLarge(%llu)", (unsigned long long)e->n);
        break;
    case MFE_E_NOT_A_MAP: put(&o, "NotAMap("); name(&o, e->member); put(&o, ")"); break;
    case MFE_E_UNKNOWN_VERSION:
        put(&o, "UnknownVersion(%llu)", (unsigned long long)e->n);
        break;
    case MFE_E_UNKNOWN_TYPE:
        put(&o, "UnknownType(");
        quoted(&o, e->value, e->value_len);
        put(&o, e->value_cut ? "...)" : ")");
        break;
    case MFE_E_MISSING_MEMBER:
        put(&o, "MissingMember("); name(&o, e->member); put(&o, ")");
        break;
    case MFE_E_WRONG_TYPE: put(&o, "WrongType("); name(&o, e->member); put(&o, ")"); break;
    case MFE_E_UNKNOWN_VALUE:
        put(&o, "UnknownValue { member: ");
        name(&o, e->member);
        put(&o, ", value: ");
        quoted(&o, e->value, e->value_len);
        put(&o, e->value_cut ? "... }" : " }");
        break;
    case MFE_E_BAD_LENGTH:
        put(&o, "BadLength { member: ");
        name(&o, e->member);
        put(&o, ", max: %llu }", (unsigned long long)e->n);
        break;
    case MFE_E_TOO_MANY:
        put(&o, "TooMany { member: ");
        name(&o, e->member);
        put(&o, ", max: %llu }", (unsigned long long)e->n);
        break;
    case MFE_E_NOT_A_RECORD_IMAGE:
        put(&o, "NotARecordImage("); name(&o, e->member); put(&o, ")");
        break;
    case MFE_E_INVALID: put(&o, "Invalid("); name(&o, e->member); put(&o, ")"); break;
    case MFE_E_FRAME_EMPTY: put(&o, "Empty"); break;
    case MFE_E_UNEXPECTED: put(&o, "Unexpected("); name(&o, e->member); put(&o, ")"); break;
    }
    return o.len > (size_t)0x7fffffff ? 0x7fffffff : (int)o.len;
}
