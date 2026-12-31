/* SPDX-License-Identifier: BSD-3-Clause */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common/df_json.h"

#define JSON_MAX_DEPTH 64
#define ARENA_BLOCK    (1u << 20)

struct ablk {
    struct ablk *next;
    size_t used, cap;
    char data[];
};

struct df_jdoc {
    struct ablk   *blocks;
    struct df_jval root;
};

struct parser {
    const char *p, *end, *start;
    struct df_jdoc *doc;
    struct df_jval *stk;
    size_t stk_len, stk_cap;
    char *err;
    size_t errlen;
    int failed;
};

static void *arena_alloc(struct df_jdoc *d, size_t n)
{
    struct ablk *b = d->blocks;

    n = (n + 7) & ~(size_t)7;
    if (b == NULL || b->cap - b->used < n) {
        size_t cap = n > ARENA_BLOCK ? n : ARENA_BLOCK;
        b = malloc(sizeof(*b) + cap);
        if (b == NULL)
            return NULL;
        b->cap = cap;
        b->used = 0;
        b->next = d->blocks;
        d->blocks = b;
    }
    b->used += n;
    return b->data + b->used - n;
}

static int perr(struct parser *ps, const char *msg)
{
    if (!ps->failed && ps->err != NULL)
        snprintf(ps->err, ps->errlen, "json: %s at offset %zu", msg, (size_t)(ps->p - ps->start));
    ps->failed = 1;
    return -1;
}

static void skip_ws(struct parser *ps)
{
    while (ps->p < ps->end && (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r'))
        ps->p++;
}

static int push(struct parser *ps, const struct df_jval *v)
{
    if (ps->stk_len == ps->stk_cap) {
        size_t nc = ps->stk_cap ? ps->stk_cap * 2 : 256;
        struct df_jval *ns = realloc(ps->stk, nc * sizeof(*ns));
        if (ns == NULL)
            return perr(ps, "out of memory");
        ps->stk = ns;
        ps->stk_cap = nc;
    }
    ps->stk[ps->stk_len++] = *v;
    return 0;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int rd_hex4(struct parser *ps, unsigned *out)
{
    unsigned v = 0;

    if (ps->end - ps->p < 4)
        return perr(ps, "bad \\u escape");
    for (int i = 0; i < 4; i++) {
        int h = hexval(ps->p[i]);
        if (h < 0)
            return perr(ps, "bad \\u escape");
        v = (v << 4) | (unsigned)h;
    }
    ps->p += 4;
    *out = v;
    return 0;
}

static int parse_string(struct parser *ps, const char **out, uint32_t *outlen)
{
    const char *s = ++ps->p;   /* 跳过 " */
    size_t maxlen = 0;
    char *buf, *o;

    /* 第一遍：找结尾，估算长度上限 */
    while (s < ps->end && *s != '"') {
        if (*s == '\\')
            s++;
        s++;
    }
    if (s >= ps->end)
        return perr(ps, "unterminated string");
    maxlen = (size_t)(s - ps->p);
    buf = arena_alloc(ps->doc, maxlen + 1);
    if (buf == NULL)
        return perr(ps, "out of memory");
    o = buf;

    while (ps->p < ps->end && *ps->p != '"') {
        unsigned char c = (unsigned char)*ps->p;

        if (c < 0x20)
            return perr(ps, "control character in string");
        if (c != '\\') {
            *o++ = (char)c;
            ps->p++;
            continue;
        }
        ps->p++;
        if (ps->p >= ps->end)
            return perr(ps, "bad escape");
        c = (unsigned char)*ps->p++;
        switch (c) {
        case '"': *o++ = '"'; break;
        case '\\': *o++ = '\\'; break;
        case '/': *o++ = '/'; break;
        case 'b': *o++ = '\b'; break;
        case 'f': *o++ = '\f'; break;
        case 'n': *o++ = '\n'; break;
        case 'r': *o++ = '\r'; break;
        case 't': *o++ = '\t'; break;
        case 'u': {
            unsigned cp, lo;
            if (rd_hex4(ps, &cp) < 0)
                return -1;
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                if (ps->end - ps->p < 6 || ps->p[0] != '\\' || ps->p[1] != 'u')
                    return perr(ps, "bad surrogate pair");
                ps->p += 2;
                if (rd_hex4(ps, &lo) < 0)
                    return -1;
                if (lo < 0xDC00 || lo > 0xDFFF)
                    return perr(ps, "bad surrogate pair");
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                return perr(ps, "bad surrogate pair");
            }
            /* UTF-8 编码最长 4 字节，不会超过 \uXXXX 的 6 字节原文 */
            if (cp < 0x80) {
                *o++ = (char)cp;
            } else if (cp < 0x800) {
                *o++ = (char)(0xC0 | (cp >> 6));
                *o++ = (char)(0x80 | (cp & 0x3F));
            } else if (cp < 0x10000) {
                *o++ = (char)(0xE0 | (cp >> 12));
                *o++ = (char)(0x80 | ((cp >> 6) & 0x3F));
                *o++ = (char)(0x80 | (cp & 0x3F));
            } else {
                *o++ = (char)(0xF0 | (cp >> 18));
                *o++ = (char)(0x80 | ((cp >> 12) & 0x3F));
                *o++ = (char)(0x80 | ((cp >> 6) & 0x3F));
                *o++ = (char)(0x80 | (cp & 0x3F));
            }
            break;
        }
        default:
            return perr(ps, "bad escape");
        }
    }
    ps->p++;   /* 跳过结尾 " */
    *o = '\0';
    *out = buf;
    *outlen = (uint32_t)(o - buf);
    return 0;
}

static int parse_number(struct parser *ps, struct df_jval *v)
{
    const char *s = ps->p;
    char tmp[64];
    size_t n;
    int is_int = 1;

    if (s < ps->end && *s == '-')
        s++;
    if (s >= ps->end || !(*s >= '0' && *s <= '9'))
        return perr(ps, "bad number");
    if (*s == '0')
        s++;
    else
        while (s < ps->end && *s >= '0' && *s <= '9')
            s++;
    if (s < ps->end && *s == '.') {
        is_int = 0;
        s++;
        if (s >= ps->end || !(*s >= '0' && *s <= '9'))
            return perr(ps, "bad number");
        while (s < ps->end && *s >= '0' && *s <= '9')
            s++;
    }
    if (s < ps->end && (*s == 'e' || *s == 'E')) {
        is_int = 0;
        s++;
        if (s < ps->end && (*s == '+' || *s == '-'))
            s++;
        if (s >= ps->end || !(*s >= '0' && *s <= '9'))
            return perr(ps, "bad number");
        while (s < ps->end && *s >= '0' && *s <= '9')
            s++;
    }
    n = (size_t)(s - ps->p);
    if (n >= sizeof(tmp))
        return perr(ps, "number too long");
    memcpy(tmp, ps->p, n);
    tmp[n] = '\0';
    v->type = DF_JNUM;
    v->u.num = strtod(tmp, NULL);
    if (is_int) {
        char *e;
        long long ll;

        errno = 0;
        ll = strtoll(tmp, &e, 10);
        if (errno == 0 && *e == '\0') {
            v->is_int = 1;
            v->inum = ll;
        }
    }
    ps->p = s;
    return 0;
}

static int parse_value(struct parser *ps, struct df_jval *v, int depth);

static int parse_container(struct parser *ps, struct df_jval *v, int depth, int is_obj)
{
    size_t base = ps->stk_len;
    char close = is_obj ? '}' : ']';

    if (depth > JSON_MAX_DEPTH)
        return perr(ps, "nesting too deep");
    ps->p++;
    skip_ws(ps);
    if (ps->p < ps->end && *ps->p == close) {
        ps->p++;
    } else {
        for (;;) {
            struct df_jval kid;
            const char *key = NULL;
            uint32_t klen;

            memset(&kid, 0, sizeof(kid));
            skip_ws(ps);
            if (is_obj) {
                if (ps->p >= ps->end || *ps->p != '"')
                    return perr(ps, "expected key");
                if (parse_string(ps, &key, &klen) < 0)
                    return -1;
                skip_ws(ps);
                if (ps->p >= ps->end || *ps->p != ':')
                    return perr(ps, "expected ':'");
                ps->p++;
                skip_ws(ps);
            }
            if (parse_value(ps, &kid, depth + 1) < 0)
                return -1;
            kid.key = key;
            if (push(ps, &kid) < 0)
                return -1;
            skip_ws(ps);
            if (ps->p < ps->end && *ps->p == ',') {
                ps->p++;
                continue;
            }
            if (ps->p < ps->end && *ps->p == close) {
                ps->p++;
                break;
            }
            return perr(ps, is_obj ? "expected ',' or '}'" : "expected ',' or ']'");
        }
    }
    v->type = is_obj ? DF_JOBJ : DF_JARR;
    v->n = (uint32_t)(ps->stk_len - base);
    v->u.kids = NULL;
    if (v->n) {
        v->u.kids = arena_alloc(ps->doc, v->n * sizeof(struct df_jval));
        if (v->u.kids == NULL)
            return perr(ps, "out of memory");
        memcpy(v->u.kids, ps->stk + base, v->n * sizeof(struct df_jval));
    }
    ps->stk_len = base;
    return 0;
}

static int match_lit(struct parser *ps, const char *lit)
{
    size_t n = strlen(lit);

    if ((size_t)(ps->end - ps->p) < n || memcmp(ps->p, lit, n) != 0)
        return perr(ps, "bad literal");
    ps->p += n;
    return 0;
}

static int parse_value(struct parser *ps, struct df_jval *v, int depth)
{
    skip_ws(ps);
    if (ps->p >= ps->end)
        return perr(ps, "unexpected end");
    switch (*ps->p) {
    case '{': return parse_container(ps, v, depth, 1);
    case '[': return parse_container(ps, v, depth, 0);
    case '"': v->type = DF_JSTR; return parse_string(ps, &v->u.str, &v->n);
    case 't': v->type = DF_JTRUE; return match_lit(ps, "true");
    case 'f': v->type = DF_JFALSE; return match_lit(ps, "false");
    case 'n': v->type = DF_JNULL; return match_lit(ps, "null");
    default:  return parse_number(ps, v);
    }
}

struct df_jdoc *df_json_parse(const char *text, size_t len, char *err, size_t errlen)
{
    struct parser ps;
    struct df_jdoc *d = calloc(1, sizeof(*d));

    if (d == NULL)
        return NULL;
    memset(&ps, 0, sizeof(ps));
    ps.p = ps.start = text;
    ps.end = text + len;
    ps.doc = d;
    ps.err = err;
    ps.errlen = errlen;
    if (err && errlen)
        err[0] = '\0';
    if (text == NULL || parse_value(&ps, &d->root, 0) < 0)
        goto fail;
    skip_ws(&ps);
    if (ps.p != ps.end) {
        perr(&ps, "trailing data");
        goto fail;
    }
    free(ps.stk);
    return d;
fail:
    if (text == NULL)
        perr(&ps, "null input");
    free(ps.stk);
    df_json_free(d);
    return NULL;
}

const struct df_jval *df_json_root(const struct df_jdoc *d) { return &d->root; }

void df_json_free(struct df_jdoc *d)
{
    if (d == NULL)
        return;
    while (d->blocks) {
        struct ablk *n = d->blocks->next;
        free(d->blocks);
        d->blocks = n;
    }
    free(d);
}

const struct df_jval *df_json_get(const struct df_jval *obj, const char *key)
{
    if (obj == NULL || obj->type != DF_JOBJ)
        return NULL;
    for (uint32_t i = 0; i < obj->n; i++)
        if (strcmp(obj->u.kids[i].key, key) == 0)
            return &obj->u.kids[i];
    return NULL;
}

const char *df_json_str(const struct df_jval *obj, const char *key, const char *def)
{
    const struct df_jval *v = df_json_get(obj, key);
    return v && v->type == DF_JSTR ? v->u.str : def;
}

int64_t df_json_int(const struct df_jval *obj, const char *key, int64_t def)
{
    const struct df_jval *v = df_json_get(obj, key);
    return v && v->type == DF_JNUM && v->is_int ? v->inum : def;
}

int df_json_bool(const struct df_jval *obj, const char *key, int def)
{
    const struct df_jval *v = df_json_get(obj, key);
    if (v == NULL)
        return def;
    if (v->type == DF_JTRUE)
        return 1;
    if (v->type == DF_JFALSE)
        return 0;
    return def;
}

/* ---------------- 生成器 ---------------- */

static void jw_put(struct df_jw *w, const char *s, size_t n)
{
    if (w->oom)
        return;
    if (w->len + n + 1 > w->cap) {
        size_t nc = w->cap ? w->cap : 1024;
        char *nb;
        while (nc < w->len + n + 1)
            nc *= 2;
        nb = realloc(w->buf, nc);
        if (nb == NULL) {
            w->oom = 1;
            return;
        }
        w->buf = nb;
        w->cap = nc;
    }
    memcpy(w->buf + w->len, s, n);
    w->len += n;
    w->buf[w->len] = '\0';
}

/*
 * 状态：need_comma[d] 表示第 d 层容器里已经写过元素；
 * need_comma[0] 复用为"刚写完键"标志，此时下一个值前不加逗号。
 */
static void jw_val_sep(struct df_jw *w)
{
    if (w->need_comma[0]) {
        w->need_comma[0] = 0;
        return;
    }
    if (w->depth > 0) {
        if (w->need_comma[w->depth])
            jw_put(w, ",", 1);
        w->need_comma[w->depth] = 1;
    }
}

void df_jw_init(struct df_jw *w) { memset(w, 0, sizeof(*w)); jw_put(w, "", 0); }
void df_jw_free(struct df_jw *w) { free(w->buf); memset(w, 0, sizeof(*w)); }

static void jw_open(struct df_jw *w, const char *c)
{
    if (w->depth >= 63) {   /* 超过可跟踪的深度：标记失败，避免生成非法 JSON */
        w->oom = 1;
        return;
    }
    jw_val_sep(w);
    jw_put(w, c, 1);
    w->depth++;
    w->need_comma[w->depth] = 0;
}

static void jw_close(struct df_jw *w, const char *c)
{
    if (w->depth > 0)
        w->depth--;
    jw_put(w, c, 1);
}

void df_jw_obj(struct df_jw *w) { jw_open(w, "{"); }
void df_jw_obj_end(struct df_jw *w) { jw_close(w, "}"); }
void df_jw_arr(struct df_jw *w) { jw_open(w, "["); }
void df_jw_arr_end(struct df_jw *w) { jw_close(w, "]"); }

static void jw_str_raw(struct df_jw *w, const char *s, size_t n)
{
    static const char hex[] = "0123456789abcdef";

    jw_put(w, "\"", 1);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        char e[7];
        if (c == '"' || c == '\\') {
            e[0] = '\\'; e[1] = (char)c;
            jw_put(w, e, 2);
        } else if (c < 0x20) {
            e[0] = '\\'; e[1] = 'u'; e[2] = '0'; e[3] = '0';
            e[4] = hex[c >> 4]; e[5] = hex[c & 15];
            jw_put(w, e, 6);
        } else {
            jw_put(w, (const char *)&s[i], 1);
        }
    }
    jw_put(w, "\"", 1);
}

void df_jw_key(struct df_jw *w, const char *k)
{
    w->need_comma[0] = 0;
    jw_val_sep(w);
    jw_str_raw(w, k, strlen(k));
    jw_put(w, ":", 1);
    w->need_comma[0] = 1;
}

void df_jw_str(struct df_jw *w, const char *s)
{
    jw_val_sep(w);
    if (s == NULL)
        jw_put(w, "null", 4);
    else
        jw_str_raw(w, s, strlen(s));
}

void df_jw_strn(struct df_jw *w, const char *s, size_t n)
{
    jw_val_sep(w);
    jw_str_raw(w, s, n);
}

void df_jw_int(struct df_jw *w, int64_t v)
{
    char b[32];
    jw_val_sep(w);
    jw_put(w, b, (size_t)snprintf(b, sizeof(b), "%lld", (long long)v));
}

void df_jw_uint(struct df_jw *w, uint64_t v)
{
    char b[32];
    jw_val_sep(w);
    jw_put(w, b, (size_t)snprintf(b, sizeof(b), "%llu", (unsigned long long)v));
}

void df_jw_bool(struct df_jw *w, int v)
{
    jw_val_sep(w);
    jw_put(w, v ? "true" : "false", v ? 4 : 5);
}

void df_jw_null(struct df_jw *w)
{
    jw_val_sep(w);
    jw_put(w, "null", 4);
}

void df_jw_raw(struct df_jw *w, const char *s, size_t n)
{
    jw_val_sep(w);
    jw_put(w, s, n);
}
