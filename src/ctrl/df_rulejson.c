/* SPDX-License-Identifier: BSD-3-Clause */
#include <arpa/inet.h>
#include <stdarg.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "ctrl/df_rulejson.h"
#include "proto/df_proto.h"

static const char *const type_names[DF_RT_NTYPES] = {
    [DF_RT_EXACT] = "exact", [DF_RT_MASK] = "mask", [DF_RT_KW] = "keyword",
    [DF_RT_HOST] = "host", [DF_RT_URL] = "url", [DF_RT_SNI] = "sni", [DF_RT_COMBO] = "combo",
};

const char *df_rule_type_name(uint8_t t) { return t < DF_RT_NTYPES && type_names[t] ? type_names[t] : "?"; }

int df_rule_type_parse(const char *s)
{
    for (int t = 1; t < DF_RT_NTYPES; t++)
        if (type_names[t] && strcmp(s, type_names[t]) == 0)
            return t;
    return -1;
}

/* ---------------- 基本值解析 ---------------- */

/* 数字或字符串形式的无符号数（支持 0x 前缀） */
static int get_uint(const struct df_jval *v, uint64_t max, uint64_t *out)
{
    char *end;
    unsigned long long x;

    if (v == NULL)
        return -1;
    if (v->type == DF_JNUM) {
        if (!v->is_int || v->inum < 0 || (uint64_t)v->inum > max)
            return -1;
        *out = (uint64_t)v->inum;
        return 0;
    }
    if (v->type != DF_JSTR || v->n == 0)
        return -1;
    x = strtoull(v->u.str, &end, 0);
    if (*end != '\0' || x > max)
        return -1;
    *out = x;
    return 0;
}

static int str_uint(const char *s, uint64_t max, uint64_t *out)
{
    char *end;
    unsigned long long x;

    if (*s == '\0' || *s == '-')
        return -1;
    x = strtoull(s, &end, 0);
    if (*end != '\0' || x > max)
        return -1;
    *out = x;
    return 0;
}

/* "a-b"、"a"、数字、"any" */
static int get_range16(const struct df_jval *v, uint16_t *lo, uint16_t *hi)
{
    uint64_t a, b;
    char buf[32], *dash;

    if (v == NULL)
        return 0;
    if (v->type == DF_JSTR && strcasecmp(v->u.str, "any") == 0) {
        *lo = 0;
        *hi = 0xffff;
        return 0;
    }
    if (v->type == DF_JNUM) {
        if (get_uint(v, 0xffff, &a) < 0)
            return -1;
        *lo = *hi = (uint16_t)a;
        return 0;
    }
    if (v->type != DF_JSTR || v->n >= sizeof(buf))
        return -1;
    memcpy(buf, v->u.str, v->n + 1);
    dash = strchr(buf, '-');
    if (dash) {
        *dash = '\0';
        if (str_uint(buf, 0xffff, &a) < 0 || str_uint(dash + 1, 0xffff, &b) < 0 || b < a)
            return -1;
    } else {
        if (str_uint(buf, 0xffff, &a) < 0)
            return -1;
        b = a;
    }
    *lo = (uint16_t)a;
    *hi = (uint16_t)b;
    return 0;
}

/* "v/m"、"v"、数字 */
static int get_valmask(const struct df_jval *v, uint32_t max, uint32_t *val, uint32_t *mask)
{
    uint64_t a, b;
    char buf[48], *sl;

    if (v == NULL)
        return 0;
    if (v->type == DF_JNUM) {
        if (get_uint(v, max, &a) < 0)
            return -1;
        *val = (uint32_t)a;
        *mask = max;
        return 0;
    }
    if (v->type != DF_JSTR || v->n >= sizeof(buf))
        return -1;
    if (strcasecmp(v->u.str, "any") == 0) {
        *val = *mask = 0;
        return 0;
    }
    memcpy(buf, v->u.str, v->n + 1);
    sl = strchr(buf, '/');
    if (sl)
        *sl = '\0';
    if (str_uint(buf, max, &a) < 0)
        return -1;
    b = max;
    if (sl && str_uint(sl + 1, max, &b) < 0)
        return -1;
    *val = (uint32_t)(a & b);
    *mask = (uint32_t)b;
    return 0;
}

static int get_proto(const struct df_jval *v, uint8_t *p, uint8_t *mask)
{
    static const struct { const char *n; uint8_t v; } names[] = {
        {"tcp", 6}, {"udp", 17}, {"icmp", 1}, {"icmpv6", 58}, {"sctp", 132}, {"gre", 47},
        {"esp", 50}, {"ah", 51},
    };
    uint32_t a, m;

    if (v == NULL)
        return 0;
    if (v->type == DF_JSTR)
        for (size_t i = 0; i < DF_ARRAY_SIZE(names); i++)
            if (strcasecmp(v->u.str, names[i].n) == 0) {
                *p = names[i].v;
                *mask = 0xff;
                return 0;
            }
    if (get_valmask(v, 0xff, &a, &m) < 0)
        return -1;
    *p = (uint8_t)a;
    *mask = (uint8_t)m;
    return 0;
}

static void prefix_mask(uint8_t *m, unsigned alen, unsigned plen)
{
    for (unsigned i = 0; i < alen; i++) {
        unsigned bits = plen >= (i + 1) * 8 ? 8 : plen > i * 8 ? plen - i * 8 : 0;
        m[i] = (uint8_t)(bits ? 0xff << (8 - bits) : 0);
    }
}

/* IP 地址，可带 /前缀 或 /掩码；"any" 表示不限。返回地址族，0 = 不限，-1 = 错误 */
static int parse_ip(const char *s, uint8_t *ip, uint8_t *mask, int allow_mask)
{
    char buf[80], *sl;
    int fam, alen;

    memset(ip, 0, 16);
    memset(mask, 0, 16);
    if (strcasecmp(s, "any") == 0 || s[0] == '\0')
        return allow_mask ? 0 : -1;
    if (strlen(s) >= sizeof(buf))
        return -1;
    strcpy(buf, s);
    sl = strchr(buf, '/');
    if (sl) {
        if (!allow_mask)
            return -1;
        *sl++ = '\0';
    }
    if (inet_pton(AF_INET, buf, ip) == 1) {
        fam = DF_AF_V4;
        alen = 4;
    } else if (inet_pton(AF_INET6, buf, ip) == 1) {
        fam = DF_AF_V6;
        alen = 16;
    } else {
        return -1;
    }
    if (sl == NULL) {
        prefix_mask(mask, (unsigned)alen, (unsigned)alen * 8);
    } else if (strchr(sl, '.') || strchr(sl, ':')) {
        if (inet_pton(fam == DF_AF_V4 ? AF_INET : AF_INET6, sl, mask) != 1)
            return -1;
    } else {
        uint64_t pl;
        if (str_uint(sl, (uint64_t)alen * 8, &pl) < 0)
            return -1;
        prefix_mask(mask, (unsigned)alen, (unsigned)pl);
    }
    for (int i = 0; i < alen; i++)
        ip[i] &= mask[i];
    for (int i = 0; i < alen; i++)
        if (mask[i])
            return fam;
    return 0;   /* 0.0.0.0/0 等同于不限 */
}

static int parse_mac(const char *s, uint8_t *mac, uint8_t *mask)
{
    unsigned b[6], m[6];
    const char *sl = strchr(s, '/');

    if (sscanf(s, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
        return -1;
    if (sl) {
        if (sscanf(sl + 1, "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6)
            return -1;
    } else {
        for (int i = 0; i < 6; i++)
            m[i] = 0xff;
    }
    for (int i = 0; i < 6; i++) {
        if (b[i] > 0xff || m[i] > 0xff)
            return -1;
        mask[i] = (uint8_t)m[i];
        mac[i] = (uint8_t)(b[i] & m[i]);
    }
    return 0;
}

/* "hex:..."、"str:..."、普通字符串 */
static int parse_bytes(const struct df_jval *v, uint8_t *out, unsigned max, unsigned *n)
{
    const char *s;

    if (v == NULL || v->type != DF_JSTR)
        return -1;
    s = v->u.str;
    if (strncmp(s, "hex:", 4) == 0) {
        unsigned k = 0;
        s += 4;
        while (*s) {
            unsigned x;
            if (*s == ' ' || *s == ':') {
                s++;
                continue;
            }
            if (!isxdigit((unsigned char)s[0]) || !isxdigit((unsigned char)s[1]) || k >= max)
                return -1;
            sscanf(s, "%2x", &x);
            out[k++] = (uint8_t)x;
            s += 2;
        }
        *n = k;
        return k ? 0 : -1;
    }
    if (strncmp(s, "str:", 4) == 0)
        s += 4;
    *n = (unsigned)strlen(s);
    if (*n == 0 || *n > max)
        return -1;
    memcpy(out, s, *n);
    return 0;
}

/* ---------------- 规则字段 ---------------- */

static void mask_defaults(struct df_mask_spec *m)
{
    memset(m, 0, sizeof(*m));
    m->sport_hi = m->dport_hi = 0xffff;
    m->vlan_hi = 0xffff;
    m->plen_hi = 0xffff;
}

#define FAIL(...) do { DF_ERRF(e, __VA_ARGS__); return -1; } while (0)

/* 未知字段一律报错：拼错的字段名不能让规则被悄悄放宽 */
static int check_keys(const struct df_jval *v, const char *what, struct df_err *e, ...)
{
    for (uint32_t i = 0; v && v->type == DF_JOBJ && i < v->n; i++) {
        const char *k = v->u.kids[i].key;
        const char *a;
        va_list ap;
        int ok = 0;

        va_start(ap, e);
        while ((a = va_arg(ap, const char *)) != NULL)
            if (strcmp(a, k) == 0) {
                ok = 1;
                break;
            }
        va_end(ap);
        if (!ok)
            FAIL("%s: unknown field '%.64s'", what, k);
    }
    return 0;
}

#define MASK_KEYS "sip", "dip", "sport", "dport", "proto", "bidir", "smac", "dmac", "vlan", \
                  "ethertype", "payload_len", "tcp_flags"
#define KW_KEYS   "base", "pattern", "mask", "offset"
#define INFO_KEYS "pattern", "match"

static int parse_mask(const struct df_jval *v, struct df_mask_spec *m, struct df_err *e)
{
    const struct df_jval *x;
    int f1 = 0, f2 = 0;
    uint32_t a, b;

    mask_defaults(m);
    if ((x = df_json_get(v, "sip")) && (x->type != DF_JSTR || (f1 = parse_ip(x->u.str, m->sip, m->sip_mask, 1)) < 0))
        FAIL("bad sip");
    if ((x = df_json_get(v, "dip")) && (x->type != DF_JSTR || (f2 = parse_ip(x->u.str, m->dip, m->dip_mask, 1)) < 0))
        FAIL("bad dip");
    if (f1 && f2 && f1 != f2)
        FAIL("sip and dip must be the same address family");
    m->family = (uint8_t)(f1 ? f1 : f2);
    if (m->family == 0) {
        memset(m->sip_mask, 0, 16);
        memset(m->dip_mask, 0, 16);
    }
    if (get_proto(df_json_get(v, "proto"), &m->proto, &m->proto_mask) < 0)
        FAIL("bad proto");
    if (get_range16(df_json_get(v, "sport"), &m->sport_lo, &m->sport_hi) < 0)
        FAIL("bad sport");
    if (get_range16(df_json_get(v, "dport"), &m->dport_lo, &m->dport_hi) < 0)
        FAIL("bad dport");
    m->bidir = (uint8_t)df_json_bool(v, "bidir", 0);
    if ((x = df_json_get(v, "smac"))) {
        if (x->type != DF_JSTR || parse_mac(x->u.str, m->smac, m->smac_mask) < 0)
            FAIL("bad smac");
        m->wide = 1;
    }
    if ((x = df_json_get(v, "dmac"))) {
        if (x->type != DF_JSTR || parse_mac(x->u.str, m->dmac, m->dmac_mask) < 0)
            FAIL("bad dmac");
        m->wide = 1;
    }
    if ((x = df_json_get(v, "vlan"))) {
        if (get_range16(x, &m->vlan_lo, &m->vlan_hi) < 0 ||
            (m->vlan_hi > 4095 && !(m->vlan_lo == 0 && m->vlan_hi == 0xffff)))
            FAIL("bad vlan (0..4095, range or \"any\")");
        if (!(m->vlan_lo == 0 && m->vlan_hi == 0xffff))
            m->wide = 1;
    }
    if ((x = df_json_get(v, "ethertype"))) {
        if (get_valmask(x, 0xffff, &a, &b) < 0)
            FAIL("bad ethertype");
        m->etype = (uint16_t)a;
        m->etype_mask = (uint16_t)b;
        m->wide = 1;
    }
    if ((x = df_json_get(v, "payload_len"))) {
        if (get_range16(x, &m->plen_lo, &m->plen_hi) < 0)
            FAIL("bad payload_len");
        m->wide = 1;
    }
    if ((x = df_json_get(v, "tcp_flags"))) {
        if (get_valmask(x, 0xff, &a, &b) < 0)
            FAIL("bad tcp_flags");
        m->tcpf = (uint8_t)a;
        m->tcpf_mask = (uint8_t)b;
        m->wide = 1;
    }
    return 0;
}

static int parse_offset(const struct df_jval *v, struct df_kw_spec *k, struct df_err *e)
{
    uint64_t a, b;

    k->mode = DF_KM_ANY;
    if (v == NULL)
        return 0;
    if (v->type == DF_JOBJ) {
        const char *mode = df_json_str(v, "mode", "any");
        if (strcmp(mode, "any") == 0)
            return 0;
        if (get_uint(df_json_get(v, "start"), 0xffff, &a) < 0)
            FAIL("offset.start required");
        if (strcmp(mode, "fixed") == 0) {
            k->mode = DF_KM_FIXED;
            k->off_lo = k->off_hi = (uint16_t)a;
            return 0;
        }
        if (strcmp(mode, "window") != 0 || get_uint(df_json_get(v, "end"), 0xffff, &b) < 0 || b < a)
            FAIL("offset: mode must be fixed/window/any; window needs start <= end");
        k->mode = DF_KM_WINDOW;
        k->off_lo = (uint16_t)a;
        k->off_hi = (uint16_t)b;
        return 0;
    }
    if (v->type == DF_JSTR) {
        const char *s = v->u.str;
        char buf[40];
        if (strcmp(s, "any") == 0)
            return 0;
        if (strncmp(s, "fixed:", 6) == 0 && str_uint(s + 6, 0xffff, &a) == 0) {
            k->mode = DF_KM_FIXED;
            k->off_lo = k->off_hi = (uint16_t)a;
            return 0;
        }
        if (strncmp(s, "window:", 7) == 0 && strlen(s) < sizeof(buf)) {
            struct df_jval tmp;
            uint16_t lo, hi;
            strcpy(buf, s + 7);
            memset(&tmp, 0, sizeof(tmp));
            tmp.type = DF_JSTR;
            tmp.u.str = buf;
            tmp.n = (uint32_t)strlen(buf);
            if (get_range16(&tmp, &lo, &hi) == 0) {
                k->mode = DF_KM_WINDOW;
                k->off_lo = lo;
                k->off_hi = hi;
                return 0;
            }
        }
    }
    FAIL("bad offset (use \"fixed:N\", \"window:A-B\" or \"any\")");
}

static int parse_kw(const struct df_jval *v, struct df_kw_spec *k, int allow_filter, struct df_err *e)
{
    static const char *const bases[] = {"l2", "l3", "l4", "payload"};
    const char *base = df_json_str(v, "base", "payload");
    const struct df_jval *mv;
    unsigned n = 0, nm = 0;
    int ok = 0;

    memset(k, 0, sizeof(*k));
    for (unsigned i = 0; i < DF_ARRAY_SIZE(bases); i++)
        if (strcmp(base, bases[i]) == 0) {
            k->base = (uint8_t)i;
            ok = 1;
        }
    if (!ok)
        FAIL("keyword base must be l2/l3/l4/payload");
    if (parse_bytes(df_json_get(v, "pattern"), k->value, DF_KW_MAX_LEN, &n) < 0)
        FAIL("keyword pattern must be 1..%d bytes (\"hex:...\" or \"str:...\")", DF_KW_MAX_LEN);
    k->len = (uint16_t)n;
    memset(k->mask, 0xff, n);
    if ((mv = df_json_get(v, "mask"))) {
        if (parse_bytes(mv, k->mask, DF_KW_MAX_LEN, &nm) < 0 || nm != n)
            FAIL("keyword mask must have the same length as pattern");
    }
    if (parse_offset(df_json_get(v, "offset"), k, e) < 0)
        return -1;
    if (allow_filter && (mv = df_json_get(v, "filter"))) {
        if (mv->type != DF_JOBJ || check_keys(mv, "keyword filter", e, MASK_KEYS, NULL) < 0 ||
            parse_mask(mv, &k->filter, e) < 0)
            return -1;
        k->has_filter = 1;
    }
    return 0;
}

static int parse_info(const struct df_jval *v, uint8_t type, struct df_info_spec *s, struct df_err *e)
{
    const char *p = df_json_str(v, "pattern", NULL);
    const char *m = df_json_str(v, "match", NULL);
    size_t n;

    memset(s, 0, sizeof(*s));
    if (p == NULL || (n = strlen(p)) == 0)
        FAIL("pattern required");
    if (type == DF_RT_URL) {
        s->match = m == NULL || strcmp(m, "exact") == 0 ? DF_IM_EXACT
                 : strcmp(m, "prefix") == 0 ? DF_IM_PREFIX
                 : strcmp(m, "substr") == 0 ? DF_IM_SUBSTR : 0xff;
        if (s->match == 0xff)
            FAIL("url match must be exact/prefix/substr");
        if (s->match != DF_IM_EXACT && n > DF_KW_MAX_LEN)
            FAIL("url prefix/substr pattern longer than %d bytes", DF_KW_MAX_LEN);
        if (n > DF_INFO_MAX_LEN)
            FAIL("pattern too long");
        memcpy(s->pat, p, n);
        /* URL 的 host 部分统一小写 */
        for (size_t i = 0; i < n && s->pat[i] != '/'; i++)
            s->pat[i] = (char)tolower((unsigned char)s->pat[i]);
        s->len = (uint16_t)n;
        return 0;
    }
    if (strncmp(p, "*.", 2) == 0) {
        s->match = DF_IM_SUFFIX;
        p += 2;
        n -= 2;
    } else {
        s->match = m && strcmp(m, "suffix") == 0 ? DF_IM_SUFFIX : DF_IM_EXACT;
        if (m && strcmp(m, "suffix") != 0 && strcmp(m, "exact") != 0)
            FAIL("match must be exact/suffix");
    }
    if (n == 0 || n > DF_HOST_MAX)
        FAIL("host name must be 1..%d bytes", DF_HOST_MAX);
    memcpy(s->pat, p, n);
    s->len = df_host_normalize(s->pat, (uint16_t)n);
    if (s->len == 0)
        FAIL("empty host name");
    return 0;
}

static int parse_exact(const struct df_jval *v, struct df_exact_spec *x, struct df_err *e)
{
    uint8_t m1[16], m2[16], pm = 0;
    const char *s1 = df_json_str(v, "sip", NULL), *s2 = df_json_str(v, "dip", NULL);
    int f1, f2;
    uint16_t lo, hi;

    memset(x, 0, sizeof(*x));
    if (s1 == NULL || s2 == NULL)
        FAIL("exact rule needs sip and dip");
    f1 = parse_ip(s1, x->sip, m1, 0);
    f2 = parse_ip(s2, x->dip, m2, 0);
    if (f1 <= 0 || f2 <= 0 || f1 != f2)
        FAIL("exact rule needs plain IPv4 or IPv6 sip/dip of the same family");
    x->family = (uint8_t)f1;
    if (get_proto(df_json_get(v, "proto"), &x->proto, &pm) < 0 || pm != 0xff)
        FAIL("exact rule needs a single proto");
    if (get_range16(df_json_get(v, "sport"), &lo, &hi) < 0 || lo != hi || df_json_get(v, "sport") == NULL)
        FAIL("exact rule needs a single sport");
    x->sport = lo;
    if (get_range16(df_json_get(v, "dport"), &lo, &hi) < 0 || lo != hi || df_json_get(v, "dport") == NULL)
        FAIL("exact rule needs a single dport");
    x->dport = lo;
    x->bidir = (uint8_t)df_json_bool(v, "bidir", 0);
    return 0;
}

static int parse_cond(const struct df_jval *cv, struct df_cond *d, uint8_t clause, unsigned idx,
                      struct df_err *e)
{
    const char *t = df_json_str(cv, "type", "");

    if (cv->type != DF_JOBJ)
        FAIL("combo condition %u must be an object", idx);
    d->neg = (uint8_t)df_json_bool(cv, "not", 0);
    d->clause = clause;
    if (strcmp(t, "mask") == 0) {
        d->type = DF_CT_MASK;
        if (check_keys(cv, "combo condition", e, "type", "not", MASK_KEYS, NULL) < 0)
            return -1;
        return parse_mask(cv, &d->u.m, e);
    }
    if (strcmp(t, "keyword") == 0) {
        d->type = DF_CT_KW;
        if (check_keys(cv, "combo condition", e, "type", "not", KW_KEYS, NULL) < 0)
            return -1;
        return parse_kw(cv, &d->u.kw, 0, e);
    }
    if (strcmp(t, "host") == 0 || strcmp(t, "sni") == 0 || strcmp(t, "url") == 0) {
        d->type = t[0] == 'h' ? DF_CT_HOST : t[0] == 's' ? DF_CT_SNI : DF_CT_URL;
        if (check_keys(cv, "combo condition", e, "type", "not", INFO_KEYS, NULL) < 0)
            return -1;
        return parse_info(cv, t[0] == 'h' ? DF_RT_HOST : t[0] == 's' ? DF_RT_SNI : DF_RT_URL,
                          &d->u.info, e);
    }
    FAIL("combo condition %u: type must be mask/keyword/host/sni/url", idx);
}

/*
 * "conds": [条件...]                 所有条件同时成立
 * "any":   [[条件...], [条件...]]    任一分支的所有条件同时成立（最多 4 个分支）
 */
static int parse_combo(const struct df_jval *v, struct df_combo_spec *c, struct df_err *e)
{
    const struct df_jval *conds = df_json_get(v, "conds"), *any = df_json_get(v, "any");
    unsigned n = 0;

    memset(c, 0, sizeof(*c));
    if ((conds == NULL) == (any == NULL))
        FAIL("combo rule needs either \"conds\" (AND) or \"any\" (OR of AND-lists)");
    if (conds) {
        if (conds->type != DF_JARR || conds->n == 0 || conds->n > DF_COMBO_MAX_COND)
            FAIL("combo \"conds\" needs 1..%d conditions", DF_COMBO_MAX_COND);
        for (uint32_t i = 0; i < conds->n; i++)
            if (parse_cond(&conds->u.kids[i], &c->cond[n++], 0, i, e) < 0)
                return -1;
    } else {
        if (any->type != DF_JARR || any->n == 0 || any->n > DF_COMBO_MAX_CLAUSE)
            FAIL("combo \"any\" needs 1..%d branches", DF_COMBO_MAX_CLAUSE);
        for (uint32_t b = 0; b < any->n; b++) {
            const struct df_jval *br = &any->u.kids[b];
            if (br->type != DF_JARR || br->n == 0)
                FAIL("combo branch %u must be a non-empty array of conditions", b);
            for (uint32_t i = 0; i < br->n; i++) {
                unsigned idx = n;
                if (n >= DF_COMBO_MAX_COND)
                    FAIL("combo rule has more than %d conditions in total", DF_COMBO_MAX_COND);
                if (parse_cond(&br->u.kids[i], &c->cond[idx], (uint8_t)b, idx, e) < 0)
                    return -1;
                n++;
            }
        }
    }
    c->ncond = (uint8_t)n;
    return 0;
}

int df_action_from_json(const struct df_jval *v, unsigned user, const struct df_names *nm,
                        struct df_action *a, struct df_err *e)
{
    const char *verdict, *s;
    const struct df_jval *x;
    uint64_t n;

    memset(a, 0, sizeof(*a));
    if (v == NULL || v->type != DF_JOBJ)
        FAIL("action must be an object");
    if (check_keys(v, "action", e, "verdict", "port", "group", "truncate", "header_only", "strip",
                   "sample", "sample_mode", "drop_tcp_no_payload", "session_dmac", "fix_len",
                   "bind_dynamic", "mark", "first_n", "dynamic_timeout", "encap", NULL) < 0)
        return -1;
    verdict = df_json_str(v, "verdict", "forward");
    if (strcmp(verdict, "drop") == 0)
        return 0;
    if (strcmp(verdict, "forward") != 0)
        FAIL("verdict must be forward or drop");
    a->verdict = DF_V_FWD;
    if ((s = df_json_str(v, "port", NULL))) {
        int p = nm && nm->port ? nm->port(nm->ctx, s) : -1;
        if (p < 0)
            FAIL("unknown port '%s'", s);
        a->out = (uint16_t)p;
    } else if ((s = df_json_str(v, "group", NULL))) {
        int g = nm && nm->group ? nm->group(nm->ctx, s) : -1;
        if (g < 0)
            FAIL("unknown port group '%s'", s);
        a->out = (uint16_t)g;
        a->out_is_group = 1;
    } else if ((x = df_json_get(v, "port")) && get_uint(x, DF_MAX_PORTS - 1, &n) == 0) {
        a->out = (uint16_t)n;
    } else {
        FAIL("forward action needs \"port\" or \"group\"");
    }
    if ((x = df_json_get(v, "truncate"))) {
        if (get_uint(x, 9600, &n) < 0 || (n && n < 14))
            FAIL("truncate must be 14..9600");
        a->trunc = (uint16_t)n;
    }
    if ((s = df_json_str(v, "header_only", NULL))) {
        a->hdr_only = strcmp(s, "l3") == 0 ? DF_HDRONLY_L3 : strcmp(s, "l4") == 0 ? DF_HDRONLY_L4 : 0xff;
        if (a->hdr_only == 0xff)
            FAIL("header_only must be l3 or l4");
    }
    if ((x = df_json_get(v, "strip"))) {
        if (x->type != DF_JARR)
            FAIL("strip must be an array");
        for (uint32_t i = 0; i < x->n; i++) {
            const char *t = x->u.kids[i].type == DF_JSTR ? x->u.kids[i].u.str : "";
            if (strcmp(t, "vlan") == 0) a->strip |= DF_STRIP_VLAN;
            else if (strcmp(t, "mpls") == 0) a->strip |= DF_STRIP_MPLS;
            else if (strcmp(t, "tunnel") == 0 || strcmp(t, "vxlan") == 0 || strcmp(t, "gre") == 0 ||
                     strcmp(t, "ipip") == 0) a->strip |= DF_STRIP_TUNNEL;
            else if (strcmp(t, "all") == 0) a->strip |= DF_STRIP_VLAN | DF_STRIP_MPLS | DF_STRIP_TUNNEL;
            else FAIL("strip items: vlan/mpls/tunnel/all");
        }
    }
    if ((x = df_json_get(v, "sample"))) {
        if (get_uint(x, 0xffffffffu, &n) < 0)
            FAIL("bad sample");
        a->sample = (uint32_t)n;
    }
    if ((s = df_json_str(v, "sample_mode", NULL))) {
        if (strcmp(s, "flow") == 0)
            a->flags |= DF_AF_SAMPLE_FLOW;
        else if (strcmp(s, "packet") != 0)
            FAIL("sample_mode must be packet or flow");
    }
    if (df_json_bool(v, "drop_tcp_no_payload", 0))
        a->flags |= DF_AF_DROP_TCP_NOPAYLOAD;
    if (df_json_bool(v, "session_dmac", 0))
        a->flags |= DF_AF_SESS_DMAC;
    if (df_json_bool(v, "fix_len", 0))
        a->flags |= DF_AF_FIX_LEN;
    if (df_json_bool(v, "bind_dynamic", 0))
        a->flags |= DF_AF_BIND_DYN;
    if ((s = df_json_str(v, "mark", NULL))) {
        a->mark = strcmp(s, "smac") == 0 ? DF_MARK_SMAC : strcmp(s, "vlan") == 0 ? DF_MARK_VLAN
                : strcmp(s, "none") == 0 ? DF_MARK_NONE : 0xff;
        if (a->mark == 0xff)
            FAIL("mark must be none/smac/vlan");
    }
    if ((x = df_json_get(v, "first_n"))) {
        if (get_uint(x, 255, &n) < 0)
            FAIL("first_n must be 0..255");
        a->first_n = (uint8_t)n;
    }
    if ((x = df_json_get(v, "dynamic_timeout"))) {
        if (get_uint(x, 65535, &n) < 0)
            FAIL("dynamic_timeout must be 0..65535");
        a->dyn_timeout = (uint16_t)n;
    }
    if ((s = df_json_str(v, "encap", NULL))) {
        int id = nm && nm->encap ? nm->encap(nm->ctx, user, s) : -1;
        if (id <= 0)
            FAIL("unknown encap template '%s'", s);
        a->encap = (uint16_t)id;
    }
    return 0;
}

int df_rule_from_json(const struct df_jval *v, unsigned user, const struct df_names *nm,
                      struct df_rule_in *r, struct df_err *e)
{
    const char *t;
    int type;
    uint64_t n;

    memset(r, 0, sizeof(*r));
    if (v == NULL || v->type != DF_JOBJ)
        FAIL("rule must be an object");
    if (get_uint(df_json_get(v, "id"), 0xfffffffeu, &n) < 0 || n == 0)
        FAIL("rule needs \"id\" 1..4294967294");
    r->rule_id = (uint32_t)n;
    n = 1000000;
    if (df_json_get(v, "prio") && get_uint(df_json_get(v, "prio"), DF_PRIO_MAX, &n) < 0)
        FAIL("rule %u: prio must be 0..%u", r->rule_id, DF_PRIO_MAX);
    r->prio = (uint32_t)n;
    t = df_json_str(v, "type", NULL);
    type = t ? df_rule_type_parse(t) : -1;
    if (type < 0)
        FAIL("rule %u: type must be exact/mask/keyword/host/url/sni/combo", r->rule_id);
    r->type = (uint8_t)type;
    {
        /* "state"、"stats" 是查询接口的输出字段，导出后直接导入时忽略 */
        int kc;
        switch (type) {
        case DF_RT_EXACT:
            kc = check_keys(v, "rule", e, "id", "type", "prio", "action", "state", "stats",
                            "sip", "dip", "sport", "dport", "proto", "bidir", NULL);
            break;
        case DF_RT_MASK:
            kc = check_keys(v, "rule", e, "id", "type", "prio", "action", "state", "stats", MASK_KEYS, NULL);
            break;
        case DF_RT_KW:
            kc = check_keys(v, "rule", e, "id", "type", "prio", "action", "state", "stats", KW_KEYS,
                            "filter", NULL);
            break;
        case DF_RT_COMBO:
            kc = check_keys(v, "rule", e, "id", "type", "prio", "action", "state", "stats", "conds", "any",
                            NULL);
            break;
        default:
            kc = check_keys(v, "rule", e, "id", "type", "prio", "action", "state", "stats", INFO_KEYS, NULL);
            break;
        }
        if (kc < 0) {
            char tmp[200];
            snprintf(tmp, sizeof(tmp), "%.199s", e ? e->msg : "");
            FAIL("rule %u: %s", r->rule_id, tmp);
        }
    }
    if (df_action_from_json(df_json_get(v, "action"), user, nm, &r->act, e) < 0) {
        char tmp[200];
        snprintf(tmp, sizeof(tmp), "%.199s", e ? e->msg : "");
        FAIL("rule %u: %s", r->rule_id, tmp);
    }
    switch (type) {
    case DF_RT_EXACT: n = (uint64_t)parse_exact(v, &r->u.x, e); break;
    case DF_RT_MASK: n = (uint64_t)parse_mask(v, &r->u.m, e); break;
    case DF_RT_KW: n = (uint64_t)parse_kw(v, &r->u.kw, 1, e); break;
    case DF_RT_HOST: case DF_RT_URL: case DF_RT_SNI:
        n = (uint64_t)parse_info(v, r->type, &r->u.info, e);
        break;
    default: n = (uint64_t)parse_combo(v, &r->u.combo, e); break;
    }
    if ((int64_t)n < 0) {
        char tmp[200];
        snprintf(tmp, sizeof(tmp), "%.199s", e ? e->msg : "");
        FAIL("rule %u: %s", r->rule_id, tmp);
    }
    return 0;
}

int df_encap_from_json(const struct df_jval *v, struct df_encap *en, struct df_err *e)
{
    static const struct { const char *n; uint8_t f; } fields[] = {
        {"dev", DF_EF_DEV}, {"slot", DF_EF_SLOT}, {"in_port", DF_EF_IN_PORT},
        {"rule_id", DF_EF_RULE_ID}, {"user", DF_EF_USER}, {"orig_len", DF_EF_ORIG_LEN},
        {"ts_sec", DF_EF_TS_SEC}, {"sess_hash", DF_EF_SESS_HASH}, {"len_from", DF_EF_LEN_FROM},
        {"ipv4_csum", DF_EF_IPV4_CSUM},
    };
    struct df_jval hex;
    const struct df_jval *fl;
    unsigned n = 0;

    memset(en, 0, sizeof(*en));
    if (v == NULL || v->type != DF_JOBJ)
        FAIL("encap must be an object");
    if (check_keys(v, "encap", e, "name", "hex", "fields", NULL) < 0)
        return -1;
    memset(&hex, 0, sizeof(hex));
    if (df_json_get(v, "hex") == NULL)
        FAIL("encap needs \"hex\"");
    hex = *df_json_get(v, "hex");
    char buf[DF_ENCAP_MAX_LEN * 3 + 8];
    if (hex.type == DF_JSTR && strncmp(hex.u.str, "hex:", 4) != 0) {
        /* 允许不带 hex: 前缀 */
        int w = snprintf(buf, sizeof(buf), "hex:%s", hex.u.str);
        if (w < 0 || (size_t)w >= sizeof(buf))
            FAIL("encap hex too long (max %d bytes)", DF_ENCAP_MAX_LEN);
        hex.u.str = buf;
        hex.n = (uint32_t)w;
    }
    if (parse_bytes(&hex, en->bytes, DF_ENCAP_MAX_LEN, &n) < 0)
        FAIL("encap hex must be 1..%d bytes", DF_ENCAP_MAX_LEN);
    en->len = (uint8_t)n;
    fl = df_json_get(v, "fields");
    if (fl && fl->type != DF_JARR)
        FAIL("encap fields must be an array");
    for (uint32_t i = 0; fl && i < fl->n; i++) {
        const struct df_jval *f = &fl->u.kids[i];
        const char *name = df_json_str(f, "field", "");
        uint64_t off, w = 2, arg = 0;
        int found = 0;

        if (check_keys(f, "encap field", e, "field", "off", "width", "arg", NULL) < 0)
            return -1;
        if (en->nfields >= DF_ENCAP_MAX_FIELDS)
            FAIL("too many encap fields");
        for (size_t k = 0; k < DF_ARRAY_SIZE(fields); k++)
            if (strcmp(name, fields[k].n) == 0) {
                en->f[en->nfields].field = fields[k].f;
                found = 1;
            }
        if (!found)
            FAIL("encap field %u: unknown field '%s'", i, name);
        if (get_uint(df_json_get(f, "off"), DF_ENCAP_MAX_LEN - 1, &off) < 0)
            FAIL("encap field %u: bad off", i);
        if (df_json_get(f, "width") && (get_uint(df_json_get(f, "width"), 4, &w) < 0 || w == 3 || w == 0))
            FAIL("encap field %u: width must be 1, 2 or 4", i);
        if (df_json_get(f, "arg") && get_uint(df_json_get(f, "arg"), 255, &arg) < 0)
            FAIL("encap field %u: bad arg", i);
        if (en->f[en->nfields].field == DF_EF_IPV4_CSUM) {
            arg = off;
            w = 2;
            if (off + 20 > en->len)
                FAIL("encap field %u: IPv4 header at %u does not fit", i, (unsigned)off);
        } else if (off + w > en->len) {
            FAIL("encap field %u: outside template", i);
        }
        en->f[en->nfields].off = (uint8_t)off;
        en->f[en->nfields].width = (uint8_t)w;
        en->f[en->nfields].arg = (uint8_t)arg;
        en->nfields++;
    }
    return 0;
}

/* ---------------- 生成 JSON ---------------- */

static void w_ip(struct df_jw *w, const char *k, uint8_t fam, const uint8_t *ip, const uint8_t *mask)
{
    char a[INET6_ADDRSTRLEN], mb[INET6_ADDRSTRLEN], buf[2 * INET6_ADDRSTRLEN + 2];
    unsigned alen = fam == DF_AF_V6 ? 16 : 4, plen = 0;
    uint8_t pm[16];
    int af = fam == DF_AF_V6 ? AF_INET6 : AF_INET;

    if (fam == 0)
        return;
    for (unsigned i = 0; i < alen * 8 && (mask[i / 8] & (0x80 >> (i % 8))); i++)
        plen++;
    if (plen == 0 && mask[0] == 0) {
        int any = 0;
        for (unsigned i = 0; i < alen; i++)
            any |= mask[i];
        if (!any)
            return;
    }
    prefix_mask(pm, alen, plen);
    inet_ntop(af, ip, a, sizeof(a));
    if (memcmp(pm, mask, alen) == 0) {
        snprintf(buf, sizeof(buf), "%s/%u", a, plen);
    } else {
        inet_ntop(af, mask, mb, sizeof(mb));
        snprintf(buf, sizeof(buf), "%s/%s", a, mb);
    }
    df_jw_kstr(w, k, buf);
}

static void w_range(struct df_jw *w, const char *k, uint16_t lo, uint16_t hi, uint16_t full_hi)
{
    char b[16];
    if (lo == 0 && hi == full_hi)
        return;
    if (lo == hi) {
        df_jw_kint(w, k, lo);
        return;
    }
    snprintf(b, sizeof(b), "%u-%u", lo, hi);
    df_jw_kstr(w, k, b);
}

static void w_valmask(struct df_jw *w, const char *k, uint32_t v, uint32_t m, uint32_t full)
{
    char b[32];
    if (m == 0)
        return;
    if (m == full) {
        snprintf(b, sizeof(b), "0x%x", v);
    } else {
        snprintf(b, sizeof(b), "0x%x/0x%x", v, m);
    }
    df_jw_kstr(w, k, b);
}

static void w_mac(struct df_jw *w, const char *k, const uint8_t *mac, const uint8_t *mask)
{
    char b[48];
    int any = 0, full = 1;
    for (int i = 0; i < 6; i++) {
        any |= mask[i];
        full &= mask[i] == 0xff;
    }
    if (!any)
        return;
    if (full)
        snprintf(b, sizeof(b), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    else
        snprintf(b, sizeof(b), "%02x:%02x:%02x:%02x:%02x:%02x/%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1],
                 mac[2], mac[3], mac[4], mac[5], mask[0], mask[1], mask[2], mask[3], mask[4], mask[5]);
    df_jw_kstr(w, k, b);
}

static void w_mask(struct df_jw *w, const struct df_mask_spec *m)
{
    w_ip(w, "sip", m->family, m->sip, m->sip_mask);
    w_ip(w, "dip", m->family, m->dip, m->dip_mask);
    if (m->proto_mask == 0xff)
        df_jw_kint(w, "proto", m->proto);
    else
        w_valmask(w, "proto", m->proto, m->proto_mask, 0xff);
    w_range(w, "sport", m->sport_lo, m->sport_hi, 0xffff);
    w_range(w, "dport", m->dport_lo, m->dport_hi, 0xffff);
    if (m->bidir)
        df_jw_kbool(w, "bidir", 1);
    if (!m->wide)
        return;
    w_mac(w, "smac", m->smac, m->smac_mask);
    w_mac(w, "dmac", m->dmac, m->dmac_mask);
    w_range(w, "vlan", m->vlan_lo, m->vlan_hi, 0xffff);
    w_valmask(w, "ethertype", m->etype, m->etype_mask, 0xffff);
    w_range(w, "payload_len", m->plen_lo, m->plen_hi, 0xffff);
    w_valmask(w, "tcp_flags", m->tcpf, m->tcpf_mask, 0xff);
}

static void w_hex(struct df_jw *w, const char *k, const uint8_t *b, unsigned n)
{
    char buf[4 + DF_KW_MAX_LEN * 2 + 1];
    int all_print = 1;

    for (unsigned i = 0; i < n; i++)
        all_print &= b[i] >= 0x20 && b[i] < 0x7f;
    (void)all_print;
    memcpy(buf, "hex:", 4);
    for (unsigned i = 0; i < n; i++)
        snprintf(buf + 4 + 2 * i, 3, "%02x", b[i]);
    buf[4 + 2 * n] = '\0';
    df_jw_kstr(w, k, buf);
}

static void w_kw(struct df_jw *w, const struct df_kw_spec *k)
{
    static const char *const bases[] = {"l2", "l3", "l4", "payload"};
    char b[40];
    int full = 1;

    df_jw_kstr(w, "base", bases[k->base & 3]);
    w_hex(w, "pattern", k->value, k->len);
    for (unsigned i = 0; i < k->len; i++)
        full &= k->mask[i] == 0xff;
    if (!full)
        w_hex(w, "mask", k->mask, k->len);
    if (k->mode == DF_KM_FIXED)
        snprintf(b, sizeof(b), "fixed:%u", k->off_lo);
    else if (k->mode == DF_KM_WINDOW)
        snprintf(b, sizeof(b), "window:%u-%u", k->off_lo, k->off_hi);
    else
        snprintf(b, sizeof(b), "any");
    df_jw_kstr(w, "offset", b);
    if (k->has_filter) {
        df_jw_key(w, "filter");
        df_jw_obj(w);
        w_mask(w, &k->filter);
        df_jw_obj_end(w);
    }
}

static void w_info(struct df_jw *w, uint8_t type, const struct df_info_spec *s)
{
    static const char *const m[] = {"exact", "suffix", "prefix", "substr"};
    if (type != DF_RT_URL && s->match == DF_IM_SUFFIX) {
        char b[DF_INFO_MAX_LEN + 3];
        snprintf(b, sizeof(b), "*.%s", s->pat);
        df_jw_kstr(w, "pattern", b);
        return;
    }
    df_jw_kstr(w, "pattern", s->pat);
    if (type == DF_RT_URL)
        df_jw_kstr(w, "match", m[s->match & 3]);
}

void df_action_to_json(struct df_jw *w, const struct df_action *a, unsigned user,
                       const struct df_names *nm)
{
    df_jw_obj(w);
    if (a->verdict != DF_V_FWD) {
        df_jw_kstr(w, "verdict", "drop");
        df_jw_obj_end(w);
        return;
    }
    df_jw_kstr(w, "verdict", "forward");
    if (a->out_is_group) {
        const char *g = nm && nm->group_name ? nm->group_name(nm->ctx, a->out) : NULL;
        if (g)
            df_jw_kstr(w, "group", g);
        else
            df_jw_kint(w, "group_index", a->out);
    } else {
        const char *p = nm && nm->port_name ? nm->port_name(nm->ctx, a->out) : NULL;
        if (p)
            df_jw_kstr(w, "port", p);
        else
            df_jw_kint(w, "port", a->out);
    }
    if (a->trunc)
        df_jw_kint(w, "truncate", a->trunc);
    if (a->hdr_only)
        df_jw_kstr(w, "header_only", a->hdr_only == DF_HDRONLY_L3 ? "l3" : "l4");
    if (a->strip) {
        df_jw_key(w, "strip");
        df_jw_arr(w);
        if (a->strip & DF_STRIP_VLAN) df_jw_str(w, "vlan");
        if (a->strip & DF_STRIP_MPLS) df_jw_str(w, "mpls");
        if (a->strip & DF_STRIP_TUNNEL) df_jw_str(w, "tunnel");
        df_jw_arr_end(w);
    }
    if (a->sample > 1) {
        df_jw_kint(w, "sample", a->sample);
        df_jw_kstr(w, "sample_mode", (a->flags & DF_AF_SAMPLE_FLOW) ? "flow" : "packet");
    }
    if (a->flags & DF_AF_DROP_TCP_NOPAYLOAD) df_jw_kbool(w, "drop_tcp_no_payload", 1);
    if (a->flags & DF_AF_SESS_DMAC) df_jw_kbool(w, "session_dmac", 1);
    if (a->flags & DF_AF_FIX_LEN) df_jw_kbool(w, "fix_len", 1);
    if (a->flags & DF_AF_BIND_DYN) df_jw_kbool(w, "bind_dynamic", 1);
    if (a->mark) df_jw_kstr(w, "mark", a->mark == DF_MARK_SMAC ? "smac" : "vlan");
    if (a->first_n) df_jw_kint(w, "first_n", a->first_n);
    if (a->dyn_timeout) df_jw_kint(w, "dynamic_timeout", a->dyn_timeout);
    if (a->encap) {
        const char *n = nm && nm->encap_name ? nm->encap_name(nm->ctx, user, a->encap) : NULL;
        if (n)
            df_jw_kstr(w, "encap", n);
    }
    df_jw_obj_end(w);
}

void df_rule_to_json(struct df_jw *w, const struct df_rule_in *r, unsigned user,
                     const struct df_names *nm)
{
    df_jw_obj(w);
    df_jw_kuint(w, "id", r->rule_id);
    df_jw_kstr(w, "type", df_rule_type_name(r->type));
    df_jw_kuint(w, "prio", r->prio);
    switch (r->type) {
    case DF_RT_EXACT: {
        char a[INET6_ADDRSTRLEN];
        int af = r->u.x.family == DF_AF_V6 ? AF_INET6 : AF_INET;
        inet_ntop(af, r->u.x.sip, a, sizeof(a));
        df_jw_kstr(w, "sip", a);
        inet_ntop(af, r->u.x.dip, a, sizeof(a));
        df_jw_kstr(w, "dip", a);
        df_jw_kint(w, "sport", r->u.x.sport);
        df_jw_kint(w, "dport", r->u.x.dport);
        df_jw_kint(w, "proto", r->u.x.proto);
        if (r->u.x.bidir)
            df_jw_kbool(w, "bidir", 1);
        break;
    }
    case DF_RT_MASK: w_mask(w, &r->u.m); break;
    case DF_RT_KW: w_kw(w, &r->u.kw); break;
    case DF_RT_HOST: case DF_RT_URL: case DF_RT_SNI: w_info(w, r->type, &r->u.info); break;
    case DF_RT_COMBO: {
        uint8_t maxc = 0;
        for (unsigned i = 0; i < r->u.combo.ncond; i++)
            if (r->u.combo.cond[i].clause > maxc)
                maxc = r->u.combo.cond[i].clause;
        df_jw_key(w, maxc ? "any" : "conds");
        df_jw_arr(w);
        for (unsigned br = 0; br <= maxc; br++) {
        if (maxc)
            df_jw_arr(w);
        for (unsigned i = 0; i < r->u.combo.ncond; i++) {
            const struct df_cond *c = &r->u.combo.cond[i];
            if (c->clause != br)
                continue;
            df_jw_obj(w);
            switch (c->type) {
            case DF_CT_MASK: df_jw_kstr(w, "type", "mask"); w_mask(w, &c->u.m); break;
            case DF_CT_KW: df_jw_kstr(w, "type", "keyword"); w_kw(w, &c->u.kw); break;
            case DF_CT_HOST: df_jw_kstr(w, "type", "host"); w_info(w, DF_RT_HOST, &c->u.info); break;
            case DF_CT_SNI: df_jw_kstr(w, "type", "sni"); w_info(w, DF_RT_SNI, &c->u.info); break;
            default: df_jw_kstr(w, "type", "url"); w_info(w, DF_RT_URL, &c->u.info); break;
            }
            if (c->neg)
                df_jw_kbool(w, "not", 1);
            df_jw_obj_end(w);
        }
        if (maxc)
            df_jw_arr_end(w);
        }
        df_jw_arr_end(w);
        break;
    }
    default: break;
    }
    df_jw_key(w, "action");
    df_action_to_json(w, &r->act, user, nm);
    df_jw_obj_end(w);
}
