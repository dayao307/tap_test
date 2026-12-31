/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * dfwd 配置文件解析与校验。字段规范见 conf/dfwd.example.json。
 *
 * 配置文件是不可信输入：未知字段、重复字段、类型错误、越界都报错，
 * 错误信息带字段路径（如 "flow.tcp_timeout"、"ports[2].mtu"），不打印 token 内容。
 * df_config_parse 从默认值开始解析；失败时不修改调用方的 *c。
 */
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <rte_config.h>

#include "common/df_json.h"
#include "common/df_util.h"
#include "ctrl/df_app.h"
#include "rule/df_kw.h"

#define CFG_MAX_FILE   (4u << 20)    /* 配置文件大小上限 */
#define FLOW_TMO_MAX   4095u         /* 流表时间轮 4096 秒，超时必须小于它 */
#define TOKEN_MIN      8
#define LIMIT_MAX      100000000u    /* 单类规则每用户上限 */

/* ---------------- 工具 ---------------- */

/* 不可信字符串转成可打印短串，只用于错误信息 */
static const char *san(const char *s, char *buf, size_t n)
{
    size_t i, max = n > 4 ? n - 4 : 0;

    for (i = 0; s[i] != '\0' && i < max; i++)
        buf[i] = (s[i] >= 0x20 && s[i] < 0x7f) ? s[i] : '?';
    if (s[i] != '\0')
        memcpy(buf + i, "...", 4);
    else
        buf[i] = '\0';
    return buf;
}

/* 字段路径："pre.key"，pre 为空时就是 "key" */
static const char *fpath(char *buf, size_t n, const char *pre, const char *key)
{
    if (pre == NULL || pre[0] == '\0')
        snprintf(buf, n, "%s", key);
    else
        snprintf(buf, n, "%s.%s", pre, key);
    return buf;
}

/* 字符串是否不含内嵌 NUL（JSON 允许 \u0000） */
static int jstr_clean(const struct df_jval *v)
{
    return v->type == DF_JSTR && strlen(v->u.str) == v->n;
}

/* 检查对象只含 allowed 中的字段且没有重复字段 */
static int check_keys(const struct df_jval *o, const char *path, const char *const *allowed,
                      struct df_err *e)
{
    char sb[48];

    if (o == NULL || o->type != DF_JOBJ) {
        DF_ERRF(e, "%s: must be an object", path[0] ? path : "config");
        return -1;
    }
    for (uint32_t i = 0; i < o->n; i++) {
        const char *k = o->u.kids[i].key;
        int ok = 0;

        for (unsigned a = 0; allowed[a] != NULL; a++)
            if (strcmp(allowed[a], k) == 0) {
                ok = 1;
                break;
            }
        if (!ok) {
            DF_ERRF(e, "unknown field '%s%s%s'", path, path[0] ? "." : "", san(k, sb, sizeof(sb)));
            return -1;
        }
        for (uint32_t j = 0; j < i; j++)
            if (strcmp(o->u.kids[j].key, k) == 0) {
                DF_ERRF(e, "duplicate field '%s%s%s'", path, path[0] ? "." : "", san(k, sb, sizeof(sb)));
                return -1;
            }
    }
    return 0;
}

/* 整数字段：不存在返回 0（保留默认值），合法返回 1，非法返回 -1 */
static int get_u64(const struct df_jval *o, const char *pre, const char *key, uint64_t lo,
                   uint64_t hi, uint64_t *out, struct df_err *e)
{
    const struct df_jval *v = df_json_get(o, key);
    char fp[96];

    if (v == NULL)
        return 0;
    if (v->type != DF_JNUM || !v->is_int || v->inum < 0 || (uint64_t)v->inum < lo ||
        (uint64_t)v->inum > hi) {
        DF_ERRF(e, "%s: must be an integer in %llu..%llu", fpath(fp, sizeof(fp), pre, key),
                (unsigned long long)lo, (unsigned long long)hi);
        return -1;
    }
    *out = (uint64_t)v->inum;
    return 1;
}

static int get_u32(const struct df_jval *o, const char *pre, const char *key, uint32_t lo,
                   uint32_t hi, uint32_t *dst, struct df_err *e)
{
    uint64_t v;
    int r = get_u64(o, pre, key, lo, hi, &v, e);

    if (r > 0)
        *dst = (uint32_t)v;
    return r;
}

static int get_u16(const struct df_jval *o, const char *pre, const char *key, uint16_t lo,
                   uint16_t hi, uint16_t *dst, struct df_err *e)
{
    uint64_t v;
    int r = get_u64(o, pre, key, lo, hi, &v, e);

    if (r > 0)
        *dst = (uint16_t)v;
    return r;
}

static int get_u8(const struct df_jval *o, const char *pre, const char *key, uint8_t lo,
                  uint8_t hi, uint8_t *dst, struct df_err *e)
{
    uint64_t v;
    int r = get_u64(o, pre, key, lo, hi, &v, e);

    if (r > 0)
        *dst = (uint8_t)v;
    return r;
}

static int get_bool(const struct df_jval *o, const char *pre, const char *key, uint8_t *dst,
                    struct df_err *e)
{
    const struct df_jval *v = df_json_get(o, key);
    char fp[96];

    if (v == NULL)
        return 0;
    if (v->type != DF_JTRUE && v->type != DF_JFALSE) {
        DF_ERRF(e, "%s: must be true or false", fpath(fp, sizeof(fp), pre, key));
        return -1;
    }
    *dst = v->type == DF_JTRUE;
    return 1;
}

/* 字符串字段，长度 minlen..size-1 */
static int get_str(const struct df_jval *o, const char *pre, const char *key, char *dst,
                   size_t size, size_t minlen, struct df_err *e)
{
    const struct df_jval *v = df_json_get(o, key);
    char fp[96];

    if (v == NULL)
        return 0;
    if (!jstr_clean(v)) {
        DF_ERRF(e, "%s: must be a string", fpath(fp, sizeof(fp), pre, key));
        return -1;
    }
    if (v->n < minlen || v->n >= size) {
        DF_ERRF(e, "%s: length must be %zu..%zu", fpath(fp, sizeof(fp), pre, key), minlen, size - 1);
        return -1;
    }
    memcpy(dst, v->u.str, (size_t)v->n + 1);
    return 1;
}

/* 必填字符串字段 */
static int req_str(const struct df_jval *o, const char *pre, const char *key, char *dst,
                   size_t size, struct df_err *e)
{
    char fp[96];
    int r = get_str(o, pre, key, dst, size, 1, e);

    if (r == 0)
        DF_ERRF(e, "%s: required", fpath(fp, sizeof(fp), pre, key));
    return r > 0 ? 0 : -1;
}

/* 枚举字符串字段 */
static int get_enum(const struct df_jval *o, const char *pre, const char *key,
                    const char *const *names, const int *vals, int *dst, struct df_err *e)
{
    const struct df_jval *v = df_json_get(o, key);
    char fp[96], want[96];
    size_t wl = 0;

    if (v == NULL)
        return 0;
    if (jstr_clean(v))
        for (unsigned i = 0; names[i] != NULL; i++)
            if (strcmp(names[i], v->u.str) == 0) {
                *dst = vals[i];
                return 1;
            }
    want[0] = '\0';
    for (unsigned i = 0; names[i] != NULL && wl < sizeof(want); i++)
        wl += (size_t)snprintf(want + wl, sizeof(want) - wl, "%s\"%s\"", i ? ", " : "", names[i]);
    DF_ERRF(e, "%s: must be one of %s", fpath(fp, sizeof(fp), pre, key), want);
    return -1;
}

/* 名字（端口、端口组、用户）：1..31 个 [A-Za-z0-9_.-]，不能全是数字（REST 里可以用下标引用） */
static int check_name(const char *s, const char *path, struct df_err *e)
{
    size_t n = strlen(s), digits = 0;

    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (!isalnum(ch) && ch != '_' && ch != '.' && ch != '-') {
            DF_ERRF(e, "%s: name may only contain letters, digits, '_', '.' and '-'", path);
            return -1;
        }
        digits += isdigit(ch) != 0;
    }
    if (n == 0 || n > 31) {
        DF_ERRF(e, "%s: name length must be 1..31", path);
        return -1;
    }
    if (digits == n) {
        DF_ERRF(e, "%s: name must not be all digits", path);
        return -1;
    }
    return 0;
}

/* token：TOKEN_MIN..127 个可打印非空白 ASCII（放在 HTTP 头里） */
static int token_ok(const char *t)
{
    size_t n = strlen(t);

    if (n < TOKEN_MIN || n > 127)
        return 0;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)t[i] <= 0x20 || (unsigned char)t[i] >= 0x7f)
            return 0;
    return 1;
}

/* 从 "token" 或 "token_env" 取 token（二选一） */
static int get_token(const struct df_jval *o, const char *pre, const char *kt, const char *ke,
                     char *dst, size_t size, int required, struct df_err *e)
{
    const struct df_jval *vt = df_json_get(o, kt), *ve = df_json_get(o, ke);
    char fp[96], env[128], sb[48];
    const char *val;

    if (vt && ve) {
        DF_ERRF(e, "%s: '%s' and '%s' are mutually exclusive", pre[0] ? pre : "config", kt, ke);
        return -1;
    }
    if (vt) {
        if (get_str(o, pre, kt, dst, size, 0, e) < 0)
            return -1;
        if (!token_ok(dst)) {
            DF_ERRF(e, "%s: must be %d..127 printable characters without spaces",
                    fpath(fp, sizeof(fp), pre, kt), TOKEN_MIN);
            return -1;
        }
        return 1;
    }
    if (ve) {
        if (get_str(o, pre, ke, env, sizeof(env), 1, e) < 0)
            return -1;
        for (size_t i = 0; env[i]; i++) {
            unsigned char ch = (unsigned char)env[i];
            if (!(isalnum(ch) || ch == '_') || (i == 0 && isdigit(ch))) {
                DF_ERRF(e, "%s: '%s' is not a valid environment variable name",
                        fpath(fp, sizeof(fp), pre, ke), san(env, sb, sizeof(sb)));
                return -1;
            }
        }
        val = getenv(env);
        if (val == NULL) {
            DF_ERRF(e, "%s: environment variable %.64s is not set", fpath(fp, sizeof(fp), pre, ke), env);
            return -1;
        }
        if (!token_ok(val) || strlen(val) >= size) {
            DF_ERRF(e, "%s: value of environment variable %.64s must be %d..127 printable characters "
                    "without spaces", fpath(fp, sizeof(fp), pre, ke), env, TOKEN_MIN);
            return -1;
        }
        snprintf(dst, size, "%s", val);
        return 1;
    }
    if (required) {
        DF_ERRF(e, "%s: '%s' or '%s' is required", pre[0] ? pre : "config", kt, ke);
        return -1;
    }
    return 0;
}

/* "a.b.c.d:port"（IPv4，端口 1..65535） */
static int addr_ok(const char *s)
{
    const char *colon = strrchr(s, ':');
    char host[INET_ADDRSTRLEN];
    struct in_addr ia;
    unsigned long port = 0;
    size_t hl;

    if (colon == NULL)
        return 0;
    hl = (size_t)(colon - s);
    if (hl == 0 || hl >= sizeof(host) || colon[1] == '\0' || strlen(colon + 1) > 5)
        return 0;
    memcpy(host, s, hl);
    host[hl] = '\0';
    if (inet_pton(AF_INET, host, &ia) != 1)
        return 0;
    for (const char *p = colon + 1; *p; p++) {
        if (!isdigit((unsigned char)*p))
            return 0;
        port = port * 10 + (unsigned long)(*p - '0');
    }
    return port >= 1 && port <= 65535;
}

static int hexval(char ch)
{
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    return -1;
}

/* "hh:hh:hh" */
static int parse_oui(const char *s, uint8_t out[3])
{
    if (strlen(s) != 8 || s[2] != ':' || s[5] != ':')
        return -1;
    for (int i = 0; i < 3; i++) {
        int hi = hexval(s[i * 3]), lo = hexval(s[i * 3 + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return 0;
}

/* ---------------- lcore 列表 ---------------- */

static const char *skip_sp(const char *p)
{
    while (*p == ' ' || *p == '\t')
        p++;
    return p;
}

static const char *rd_num(const char *p, unsigned *v)
{
    unsigned x = 0;

    if (!isdigit((unsigned char)*p))
        return NULL;
    while (isdigit((unsigned char)*p)) {
        x = x * 10 + (unsigned)(*p - '0');
        if (x >= RTE_MAX_LCORE)
            return NULL;
        p++;
    }
    *v = x;
    return p;
}

int df_parse_lcores(const char *s, unsigned *out, unsigned max)
{
    uint8_t seen[RTE_MAX_LCORE];
    const char *p;
    unsigned n = 0;

    if (s == NULL)
        return -1;
    memset(seen, 0, sizeof(seen));
    p = skip_sp(s);
    if (*p == '\0')
        return 0;
    for (;;) {
        unsigned a, b;

        p = rd_num(skip_sp(p), &a);
        if (p == NULL)
            return -1;
        p = skip_sp(p);
        b = a;
        if (*p == '-') {
            p = rd_num(skip_sp(p + 1), &b);
            if (p == NULL || b < a)
                return -1;
            p = skip_sp(p);
        }
        for (unsigned x = a; x <= b; x++) {
            if (seen[x] || n >= max || out == NULL)
                return -1;
            seen[x] = 1;
            out[n++] = x;
        }
        if (*p == '\0')
            break;
        if (*p != ',')
            return -1;
        p++;
    }
    return (int)n;
}

static int check_lcores(const char *s, const char *field, unsigned *out, unsigned max,
                        struct df_err *e)
{
    char sb[48];
    int n = df_parse_lcores(s, out, max);

    if (n < 0)
        DF_ERRF(e, "%s: invalid lcore list '%s' (e.g. \"2-5,8\"; ids < %d, no duplicates, at most %u)",
                field, san(s, sb, sizeof(sb)), RTE_MAX_LCORE, max);
    return n;
}

/* ---------------- 各部分 ---------------- */

static int parse_eal(const struct df_jval *v, struct df_config *c, struct df_err *e)
{
    size_t off;

    if (v->type != DF_JARR) {
        DF_ERRF(e, "eal: must be an array of strings");
        return -1;
    }
    /* argv[0] + 参数 + 结尾 NULL */
    if (v->n + 2 > DF_ARRAY_SIZE(c->eal_argv)) {
        DF_ERRF(e, "eal: too many arguments (max %zu)", DF_ARRAY_SIZE(c->eal_argv) - 2);
        return -1;
    }
    c->eal_argc = 0;
    off = strlen("dfwd") + 1;
    memcpy(c->eal_buf, "dfwd", off);
    c->eal_argv[c->eal_argc++] = c->eal_buf;
    for (uint32_t i = 0; i < v->n; i++) {
        const struct df_jval *a = &v->u.kids[i];

        if (!jstr_clean(a) || a->n == 0) {
            DF_ERRF(e, "eal[%u]: must be a non-empty string", i);
            return -1;
        }
        if (off + a->n + 1 > sizeof(c->eal_buf)) {
            DF_ERRF(e, "eal: arguments too long (max %zu bytes)", sizeof(c->eal_buf));
            return -1;
        }
        memcpy(c->eal_buf + off, a->u.str, (size_t)a->n + 1);
        c->eal_argv[c->eal_argc++] = c->eal_buf + off;
        off += (size_t)a->n + 1;
    }
    c->eal_argv[c->eal_argc] = NULL;
    return 0;
}

static int parse_vxlan(const struct df_jval *v, struct df_config *c, struct df_err *e)
{
    if (v->type != DF_JARR || v->n > DF_MAX_VXLAN_PORT) {
        DF_ERRF(e, "vxlan_ports: must be an array of at most %d UDP ports", DF_MAX_VXLAN_PORT);
        return -1;
    }
    c->n_vxlan = 0;
    for (uint32_t i = 0; i < v->n; i++) {
        const struct df_jval *p = &v->u.kids[i];

        if (p->type != DF_JNUM || !p->is_int || p->inum < 1 || p->inum > 65535) {
            DF_ERRF(e, "vxlan_ports[%u]: must be an integer in 1..65535", i);
            return -1;
        }
        for (unsigned j = 0; j < c->n_vxlan; j++)
            if (c->vxlan_ports[j] == p->inum) {
                DF_ERRF(e, "vxlan_ports[%u]: duplicate port %lld", i, (long long)p->inum);
                return -1;
            }
        c->vxlan_ports[c->n_vxlan++] = (uint16_t)p->inum;
    }
    return 0;
}

static int parse_ports(const struct df_jval *v, struct df_config *c, struct df_err *e)
{
    static const char *const keys[] = {"name", "dev", "rx", "tx", "mtu", NULL};
    unsigned nrx = 0;

    if (v->type != DF_JARR) {
        DF_ERRF(e, "ports: must be an array");
        return -1;
    }
    if (v->n == 0 || v->n > DF_MAX_PORTS) {
        DF_ERRF(e, "ports: must have 1..%d entries", DF_MAX_PORTS);
        return -1;
    }
    for (uint32_t i = 0; i < v->n; i++) {
        const struct df_jval *o = &v->u.kids[i];
        struct df_port_cfg *p = &c->ports[i];
        char pre[32], fp[64];

        snprintf(pre, sizeof(pre), "ports[%u]", i);
        memset(p, 0, sizeof(*p));
        p->mtu = 1500;
        p->socket = -1;
        if (check_keys(o, pre, keys, e) < 0 ||
            req_str(o, pre, "name", p->name, sizeof(p->name), e) < 0 ||
            check_name(p->name, fpath(fp, sizeof(fp), pre, "name"), e) < 0 ||
            req_str(o, pre, "dev", p->dev, sizeof(p->dev), e) < 0)
            return -1;
        for (const char *d = p->dev; *d; d++)
            if ((unsigned char)*d <= 0x20 || (unsigned char)*d >= 0x7f) {
                DF_ERRF(e, "%s.dev: must not contain spaces or control characters", pre);
                return -1;
            }
        if (get_bool(o, pre, "rx", &p->rx, e) < 0 || get_bool(o, pre, "tx", &p->tx, e) < 0 ||
            get_u16(o, pre, "mtu", 68, 16000, &p->mtu, e) < 0)
            return -1;
        if (!p->rx && !p->tx) {
            DF_ERRF(e, "%s: at least one of 'rx' and 'tx' must be true", pre);
            return -1;
        }
        for (uint32_t j = 0; j < i; j++) {
            if (strcmp(c->ports[j].name, p->name) == 0) {
                DF_ERRF(e, "%s.name: duplicate port name '%s'", pre, p->name);
                return -1;
            }
            if (strcmp(c->ports[j].dev, p->dev) == 0) {
                DF_ERRF(e, "%s.dev: device '%s' is already used by ports[%u]", pre, p->dev, j);
                return -1;
            }
        }
        nrx += p->rx;
    }
    c->nports = v->n;
    if (nrx == 0) {
        DF_ERRF(e, "ports: at least one port must have \"rx\": true");
        return -1;
    }
    return 0;
}

static int port_index(const struct df_config *c, const char *name)
{
    for (unsigned i = 0; i < c->nports; i++)
        if (strcmp(c->ports[i].name, name) == 0)
            return (int)i;
    return -1;
}

static int parse_groups(const struct df_jval *v, struct df_config *c, struct df_err *e)
{
    static const char *const keys[] = {"name", "members", NULL};

    if (v->type != DF_JARR || v->n > DF_MAX_GROUPS) {
        DF_ERRF(e, "port_groups: must be an array of at most %d groups", DF_MAX_GROUPS);
        return -1;
    }
    for (uint32_t i = 0; i < v->n; i++) {
        const struct df_jval *o = &v->u.kids[i], *m;
        struct df_group_cfg *g = &c->groups[i];
        char pre[32], fp[64], sb[48];

        snprintf(pre, sizeof(pre), "port_groups[%u]", i);
        memset(g, 0, sizeof(*g));
        if (check_keys(o, pre, keys, e) < 0 ||
            req_str(o, pre, "name", g->name, sizeof(g->name), e) < 0 ||
            check_name(g->name, fpath(fp, sizeof(fp), pre, "name"), e) < 0)
            return -1;
        if (port_index(c, g->name) >= 0) {
            DF_ERRF(e, "%s.name: '%s' is already a port name", pre, g->name);
            return -1;
        }
        for (uint32_t j = 0; j < i; j++)
            if (strcmp(c->groups[j].name, g->name) == 0) {
                DF_ERRF(e, "%s.name: duplicate group name '%s'", pre, g->name);
                return -1;
            }
        m = df_json_get(o, "members");
        if (m == NULL || m->type != DF_JARR || m->n == 0 || m->n > DF_MAX_GROUP_MEMBERS) {
            DF_ERRF(e, "%s.members: must be an array of 1..%d port names", pre, DF_MAX_GROUP_MEMBERS);
            return -1;
        }
        for (uint32_t k = 0; k < m->n; k++) {
            const struct df_jval *s = &m->u.kids[k];
            int pi;

            if (!jstr_clean(s)) {
                DF_ERRF(e, "%s.members[%u]: must be a port name", pre, k);
                return -1;
            }
            pi = port_index(c, s->u.str);
            if (pi < 0) {
                DF_ERRF(e, "%s.members[%u]: no such port '%s'", pre, k, san(s->u.str, sb, sizeof(sb)));
                return -1;
            }
            if (!c->ports[pi].tx) {
                DF_ERRF(e, "%s.members[%u]: port '%s' is not an output port (\"tx\": false)", pre, k,
                        s->u.str);
                return -1;
            }
            for (uint32_t j = 0; j < k; j++)
                if (strcmp(g->member[j], s->u.str) == 0) {
                    DF_ERRF(e, "%s.members[%u]: duplicate member '%s'", pre, k, s->u.str);
                    return -1;
                }
            snprintf(g->member[k], sizeof(g->member[k]), "%s", s->u.str);
        }
        g->n = m->n;
    }
    c->ngroups = v->n;
    return 0;
}

/* 流超时：1..4095 秒，流表老化时间轮只有 4096 个 1 秒的槽 */
static int get_timeout(const struct df_jval *o, const char *key, uint32_t *dst, struct df_err *e)
{
    uint32_t v = *dst;
    int r = get_u32(o, "flow", key, 1, UINT32_MAX, &v, e);

    if (r > 0 && v > FLOW_TMO_MAX) {
        DF_ERRF(e, "flow.%s: %u s is too long, must be 1..%u s (the flow timer wheel has %u slots)",
                key, v, FLOW_TMO_MAX, FLOW_TMO_MAX + 1);
        return -1;
    }
    if (r > 0)
        *dst = v;
    return r;
}

static int parse_flow(const struct df_jval *o, struct df_config *c, struct df_err *e)
{
    static const char *const keys[] = {"capacity", "tcp_timeout", "tcp_close_timeout", "udp_timeout",
                                       "on_full", "reasm_bufs", NULL};
    static const char *const full_n[] = {"bypass", "evict", NULL};
    static const int full_v[] = {0, 1};
    int ev = c->flow_evict;

    if (check_keys(o, "flow", keys, e) < 0 ||
        get_u32(o, "flow", "capacity", 1, 1000000000u, &c->flow_capacity, e) < 0 ||
        get_timeout(o, "tcp_timeout", &c->tcp_timeout, e) < 0 ||
        get_timeout(o, "tcp_close_timeout", &c->tcp_close_timeout, e) < 0 ||
        get_timeout(o, "udp_timeout", &c->udp_timeout, e) < 0 ||
        get_enum(o, "flow", "on_full", full_n, full_v, &ev, e) < 0 ||
        get_u32(o, "flow", "reasm_bufs", 0, 65536, &c->reasm_bufs, e) < 0)
        return -1;
    c->flow_evict = (uint8_t)ev;
    return 0;
}

static int parse_limits(const struct df_jval *o, struct df_config *c, struct df_err *e)
{
    static const char *const keys[] = {"exact4", "exact6", "mask", "keyword", "host", "url", "sni",
                                       "combo", NULL};
    struct df_store_limits *l = &c->lim;

    if (check_keys(o, "limits", keys, e) < 0 ||
        get_u32(o, "limits", "exact4", 0, LIMIT_MAX, &l->exact4, e) < 0 ||
        get_u32(o, "limits", "exact6", 0, LIMIT_MAX, &l->exact6, e) < 0 ||
        get_u32(o, "limits", "mask", 0, LIMIT_MAX, &l->mask, e) < 0 ||
        get_u32(o, "limits", "keyword", 0, LIMIT_MAX, &l->kw, e) < 0 ||
        get_u32(o, "limits", "host", 0, LIMIT_MAX, &l->host, e) < 0 ||
        get_u32(o, "limits", "url", 0, LIMIT_MAX, &l->url, e) < 0 ||
        get_u32(o, "limits", "sni", 0, LIMIT_MAX, &l->sni, e) < 0 ||
        get_u32(o, "limits", "combo", 0, LIMIT_MAX, &l->combo, e) < 0)
        return -1;
    return 0;
}

/* netflow 段：配置文件和 PUT /api/v1/system/netflow 共用。在 c 的当前值上修改，失败时 c 可能被改了一部分 */
int df_config_parse_netflow(const struct df_jval *o, struct df_config *c, struct df_err *e)
{
    static const char *const keys[] = {"enabled", "version", "collectors", "active_timeout",
                                       "source_id", "template_interval", NULL};
    const struct df_jval *v;
    uint8_t en = (uint8_t)c->nf_enabled;

    if (check_keys(o, "netflow", keys, e) < 0 || get_bool(o, "netflow", "enabled", &en, e) < 0 ||
        get_u32(o, "netflow", "active_timeout", 1, 86400, &c->nf_active_timeout, e) < 0 ||
        get_u32(o, "netflow", "source_id", 0, UINT32_MAX, &c->nf.source_id, e) < 0 ||
        get_u32(o, "netflow", "template_interval", 1, 3600, &c->nf.tmpl_interval, e) < 0)
        return -1;
    c->nf_enabled = en;
    if ((v = df_json_get(o, "version")) != NULL) {
        if (v->type == DF_JNUM && v->is_int && (v->inum == 5 || v->inum == 9 || v->inum == 10))
            c->nf.version = (int)v->inum;
        else if (jstr_clean(v) && strcmp(v->u.str, "ipfix") == 0)
            c->nf.version = 10;
        else {
            DF_ERRF(e, "netflow.version: must be 5, 9, 10 or \"ipfix\"");
            return -1;
        }
    }
    if ((v = df_json_get(o, "collectors")) != NULL) {
        char sb[48];

        if (v->type != DF_JARR || v->n > DF_NF_MAX_COLLECTORS) {
            DF_ERRF(e, "netflow.collectors: must be an array of at most %d \"ip:port\" strings",
                    DF_NF_MAX_COLLECTORS);
            return -1;
        }
        c->nf.ncollectors = 0;
        for (uint32_t i = 0; i < v->n; i++) {
            const struct df_jval *s = &v->u.kids[i];

            if (!jstr_clean(s) || s->n >= sizeof(c->nf.collectors[0]) || !addr_ok(s->u.str)) {
                DF_ERRF(e, "netflow.collectors[%u]: '%s' is not an IPv4 \"ip:port\"", i,
                        s->type == DF_JSTR ? san(s->u.str, sb, sizeof(sb)) : "?");
                return -1;
            }
            for (unsigned j = 0; j < c->nf.ncollectors; j++)
                if (strcmp(c->nf.collectors[j], s->u.str) == 0) {
                    DF_ERRF(e, "netflow.collectors[%u]: duplicate collector '%s'", i, s->u.str);
                    return -1;
                }
            snprintf(c->nf.collectors[c->nf.ncollectors++], sizeof(c->nf.collectors[0]), "%s",
                     s->u.str);
        }
    }
    if (c->nf_enabled && c->nf.ncollectors == 0) {
        DF_ERRF(e, "netflow.collectors: at least one collector is required when netflow.enabled is true");
        return -1;
    }
    return 0;
}

static int parse_mgmt(const struct df_jval *o, struct df_config *c, struct df_err *e)
{
    static const char *const keys[] = {"listen", "admin_token", "admin_token_env", "data_dir",
                                       "max_body_mb", NULL};
    uint32_t mb = (uint32_t)(c->max_body >> 20);
    char sb[48];

    if (check_keys(o, "mgmt", keys, e) < 0 ||
        get_str(o, "mgmt", "listen", c->mgmt_listen, sizeof(c->mgmt_listen), 0, e) < 0 ||
        get_token(o, "mgmt", "admin_token", "admin_token_env", c->admin_token,
                  sizeof(c->admin_token), 0, e) < 0 ||
        get_str(o, "mgmt", "data_dir", c->data_dir, sizeof(c->data_dir), 0, e) < 0 ||
        get_u32(o, "mgmt", "max_body_mb", 1, 4096, &mb, e) < 0)
        return -1;
    if (c->mgmt_listen[0] && !addr_ok(c->mgmt_listen)) {
        DF_ERRF(e, "mgmt.listen: '%s' is not an IPv4 \"ip:port\" (use \"\" to disable)",
                san(c->mgmt_listen, sb, sizeof(sb)));
        return -1;
    }
    c->max_body = (size_t)mb << 20;
    return 0;
}

static int parse_users(const struct df_jval *v, struct df_config *c, struct df_err *e)
{
    static const char *const keys[] = {"name", "token", "token_env", NULL};

    if (v->type != DF_JARR || v->n == 0 || v->n > DF_MAX_USER) {
        DF_ERRF(e, "users: must be an array of 1..%d users", DF_MAX_USER);
        return -1;
    }
    for (uint32_t i = 0; i < v->n; i++) {
        const struct df_jval *o = &v->u.kids[i];
        struct df_user_cfg *u = &c->users[i];
        char pre[32], fp[64];

        snprintf(pre, sizeof(pre), "users[%u]", i);
        memset(u, 0, sizeof(*u));
        if (check_keys(o, pre, keys, e) < 0 ||
            req_str(o, pre, "name", u->name, sizeof(u->name), e) < 0 ||
            check_name(u->name, fpath(fp, sizeof(fp), pre, "name"), e) < 0 ||
            get_token(o, pre, "token", "token_env", u->token, sizeof(u->token), 1, e) < 0)
            return -1;
        for (uint32_t j = 0; j < i; j++) {
            if (strcmp(c->users[j].name, u->name) == 0) {
                DF_ERRF(e, "%s.name: duplicate user name '%s'", pre, u->name);
                return -1;
            }
            if (strcmp(c->users[j].token, u->token) == 0) {
                DF_ERRF(e, "%s: token must differ from the token of users[%u]", pre, j);
                return -1;
            }
        }
    }
    c->nusers = v->n;
    return 0;
}

/* 跨字段校验 */
static int validate(struct df_config *c, struct df_err *e)
{
    unsigned wl[DF_MAX_WORKERS], dl[DF_MAX_WORKERS];
    int nw, nd;
    uint64_t total;

    if (c->nports == 0) {
        DF_ERRF(e, "ports: required");
        return -1;
    }
    if (c->nusers == 0) {
        DF_ERRF(e, "users: at least one user is required");
        return -1;
    }
    nw = check_lcores(c->worker_lcores, "workers", wl, DF_MAX_WORKERS, e);
    if (nw < 0)
        return -1;
    nd = check_lcores(c->dispatch_lcores, "dispatchers", dl, DF_MAX_WORKERS, e);
    if (nd < 0)
        return -1;
    if (c->rx_mode == DF_RX_DISPATCH) {
        if (nd == 0) {
            DF_ERRF(e, "dispatchers: at least one lcore is required when rx_mode is \"dispatch\"");
            return -1;
        }
        for (int i = 0; i < nd; i++)
            for (int j = 0; j < nw; j++)
                if (dl[i] == wl[j]) {
                    DF_ERRF(e, "dispatchers: lcore %u is also listed in workers", dl[i]);
                    return -1;
                }
    }
    /* 与 df_store_create 的计算一致：每用户规则下标空间 */
    total = (uint64_t)c->lim.exact4 + c->lim.exact6 + c->lim.mask + c->lim.kw + c->lim.host +
            c->lim.url + c->lim.sni + (uint64_t)c->lim.combo * (DF_COMBO_MAX_COND + 1) + 16;
    if (total > DF_RIDX_MASK) {
        DF_ERRF(e, "limits: %llu rules per user exceed the index space (%u)",
                (unsigned long long)total, DF_RIDX_MASK);
        return -1;
    }
    if (c->kw_engine == DF_KWE_HYPERSCAN && !df_kw_hs_available()) {
        DF_ERRF(e, "keyword_engine: hyperscan support is not compiled in (use \"auto\" or \"builtin\")");
        return -1;
    }
    if (c->mgmt_listen[0] && c->admin_token[0] == '\0') {
        DF_ERRF(e, "mgmt: 'admin_token' or 'admin_token_env' is required when mgmt.listen is set");
        return -1;
    }
    for (unsigned i = 0; i < c->nusers && c->admin_token[0]; i++)
        if (strcmp(c->users[i].token, c->admin_token) == 0) {
            DF_ERRF(e, "users[%u]: token must differ from the admin token", i);
            return -1;
        }
    return 0;
}

static int parse_root(const struct df_jval *r, struct df_config *c, struct df_err *e)
{
    static const char *const keys[] = {
        "eal", "device_id", "slot_id", "match_layer", "rx_mode", "dispatch_hash", "vxlan_ports",
        "ports", "port_groups", "workers", "dispatchers", "rx_desc", "tx_desc", "burst",
        "mbufs_per_socket", "mbuf_data_room", "ring_size", "flow", "info_max_pkts",
        "dynamic_timeout", "session_dmac_oui", "stats_all_hits", "keyword_engine",
        "acl_max_size_mb", "limits", "netflow", "mgmt", "users", "log_level", "keyword_max_pkts",
        "keyword_max_bytes", "acl_chunk_rules", NULL};
    static const char *const log_n[] = {"err", "warn", "info", "debug", NULL};
    static const int log_v[] = {DF_LOG_ERR, DF_LOG_WARN, DF_LOG_INFO, DF_LOG_DEBUG};
    static const char *const layer_n[] = {"inner", "outer", NULL};
    static const int layer_v[] = {1, 0};
    static const char *const mode_n[] = {"direct", "dispatch", NULL};
    static const int mode_v[] = {DF_RX_DIRECT, DF_RX_DISPATCH};
    static const char *const hash_n[] = {"5tuple", "2tuple", NULL};
    static const int hash_v[] = {DF_DH_5TUPLE, DF_DH_2TUPLE};
    static const char *const kwe_n[] = {"auto", "hyperscan", "builtin", NULL};
    static const int kwe_v[] = {DF_KWE_AUTO, DF_KWE_HYPERSCAN, DF_KWE_BUILTIN};
    const struct df_jval *v;
    int layer = c->match_inner, mode = c->rx_mode, dh = c->disp_hash, kwe = c->kw_engine;
    uint32_t acl_mb = (uint32_t)(c->acl_max_size >> 20);
    char oui[16];

    if (check_keys(r, "", keys, e) < 0)
        return -1;
    if ((v = df_json_get(r, "eal")) != NULL && parse_eal(v, c, e) < 0)
        return -1;
    if (get_u8(r, "", "device_id", 0, 255, &c->dev_id, e) < 0 ||
        get_u8(r, "", "slot_id", 0, 255, &c->slot_id, e) < 0 ||
        get_enum(r, "", "match_layer", layer_n, layer_v, &layer, e) < 0 ||
        get_enum(r, "", "rx_mode", mode_n, mode_v, &mode, e) < 0 ||
        get_enum(r, "", "dispatch_hash", hash_n, hash_v, &dh, e) < 0)
        return -1;
    c->match_inner = (uint8_t)layer;
    c->rx_mode = (uint8_t)mode;
    c->disp_hash = (uint8_t)dh;
    if ((v = df_json_get(r, "vxlan_ports")) != NULL && parse_vxlan(v, c, e) < 0)
        return -1;
    if ((v = df_json_get(r, "ports")) != NULL && parse_ports(v, c, e) < 0)
        return -1;
    if ((v = df_json_get(r, "port_groups")) != NULL && parse_groups(v, c, e) < 0)
        return -1;
    if (get_str(r, "", "workers", c->worker_lcores, sizeof(c->worker_lcores), 0, e) < 0 ||
        get_str(r, "", "dispatchers", c->dispatch_lcores, sizeof(c->dispatch_lcores), 0, e) < 0 ||
        get_u16(r, "", "rx_desc", 64, 32768, &c->rx_desc, e) < 0 ||
        get_u16(r, "", "tx_desc", 64, 32768, &c->tx_desc, e) < 0 ||
        get_u16(r, "", "burst", 8, 512, &c->burst, e) < 0 ||
        get_u32(r, "", "mbufs_per_socket", 4096, 64u << 20, &c->mbufs_per_socket, e) < 0 ||
        get_u16(r, "", "mbuf_data_room", RTE_PKTMBUF_HEADROOM + 256, UINT16_MAX,
                &c->mbuf_data_room, e) < 0 ||
        get_u32(r, "", "ring_size", 64, 1u << 20, &c->ring_size, e) < 0)
        return -1;
    if (c->ring_size & (c->ring_size - 1)) {
        DF_ERRF(e, "ring_size: must be a power of two");
        return -1;
    }
    if ((v = df_json_get(r, "flow")) != NULL && parse_flow(v, c, e) < 0)
        return -1;
    if (get_u8(r, "", "info_max_pkts", 1, 255, &c->info_max_pkts, e) < 0 ||
        get_u32(r, "", "dynamic_timeout", 1, 65535, &c->dyn_timeout, e) < 0 ||
        get_str(r, "", "session_dmac_oui", oui, sizeof(oui), 0, e) < 0 ||
        get_bool(r, "", "stats_all_hits", &c->stats_all_hits, e) < 0 ||
        get_enum(r, "", "keyword_engine", kwe_n, kwe_v, &kwe, e) < 0 ||
        get_u32(r, "", "acl_max_size_mb", 0, 65536, &acl_mb, e) < 0 ||
        get_enum(r, "", "log_level", log_n, log_v, &c->log_level, e) < 0 ||
        get_u32(r, "", "keyword_max_pkts", 0, 0xffffffffu, &c->kw_max_pkts, e) < 0 ||
        get_u32(r, "", "keyword_max_bytes", 0, 65535, &c->kw_max_bytes, e) < 0 ||
        get_u32(r, "", "acl_chunk_rules", 0, 100000000, &c->acl_chunk, e) < 0)
        return -1;
    c->kw_engine = kwe;
    c->acl_max_size = (size_t)acl_mb << 20;
    if (df_json_get(r, "session_dmac_oui") != NULL && parse_oui(oui, c->sess_oui) < 0) {
        DF_ERRF(e, "session_dmac_oui: must look like \"02:00:5e\"");
        return -1;
    }
    if ((v = df_json_get(r, "limits")) != NULL && parse_limits(v, c, e) < 0)
        return -1;
    if ((v = df_json_get(r, "netflow")) != NULL && df_config_parse_netflow(v, c, e) < 0)
        return -1;
    if ((v = df_json_get(r, "mgmt")) != NULL && parse_mgmt(v, c, e) < 0)
        return -1;
    if ((v = df_json_get(r, "users")) != NULL && parse_users(v, c, e) < 0)
        return -1;
    return validate(c, e);
}

/* ---------------- 接口 ---------------- */

void df_config_defaults(struct df_config *c)
{
    memset(c, 0, sizeof(*c));
    memcpy(c->eal_buf, "dfwd", 5);
    c->eal_argv[0] = c->eal_buf;
    c->eal_argc = 1;

    c->match_inner = 1;
    c->rx_mode = DF_RX_DIRECT;
    c->disp_hash = DF_DH_5TUPLE;
    c->vxlan_ports[0] = 4789;
    c->n_vxlan = 1;

    c->rx_desc = 4096;
    c->tx_desc = 4096;
    c->burst = 32;
    c->mbufs_per_socket = 524288;
    c->mbuf_data_room = 2176;
    c->ring_size = 4096;

    c->flow_capacity = 10000000;
    c->tcp_timeout = 300;
    c->tcp_close_timeout = 10;
    c->udp_timeout = 60;
    c->flow_evict = 0;
    c->reasm_bufs = 4096;
    c->info_max_pkts = 4;
    c->log_level = DF_LOG_INFO;
    c->dyn_timeout = 300;
    c->sess_oui[0] = 0x02;
    c->sess_oui[1] = 0x00;
    c->sess_oui[2] = 0x5e;
    c->stats_all_hits = 1;

    c->nf_enabled = 0;
    c->nf.version = 9;
    c->nf.source_id = 0;
    c->nf.tmpl_interval = 60;
    c->nf_active_timeout = 60;

    c->lim = (struct df_store_limits){2000000, 1000000, 100000, 10000, 100000, 100000, 100000, 5000};
    c->kw_engine = DF_KWE_AUTO;
    c->acl_max_size = 0;

    snprintf(c->mgmt_listen, sizeof(c->mgmt_listen), "127.0.0.1:8080");
    c->max_body = (size_t)512 << 20;
}

/* 把 df_json 的 "json: <原因> at offset N" 换成行号、列号 */
static void json_error(const char *txt, size_t len, const char *jerr, struct df_err *e)
{
    const char *msg = strncmp(jerr, "json: ", 6) == 0 ? jerr + 6 : jerr;
    const char *at = strstr(msg, " at offset ");
    unsigned line = 1, col = 1;
    size_t off;

    if (at == NULL) {
        DF_ERRF(e, "invalid JSON: %s", msg);
        return;
    }
    off = (size_t)strtoull(at + 11, NULL, 10);
    for (size_t i = 0; i < off && i < len; i++) {
        if (txt[i] == '\n') {
            line++;
            col = 1;
        } else {
            col++;
        }
    }
    DF_ERRF(e, "invalid JSON at line %u, column %u: %.*s", line, col, (int)(at - msg), msg);
}

int df_config_parse(const char *json, size_t len, struct df_config *c, struct df_err *e)
{
    struct df_config *t;
    struct df_jdoc *d;
    char jerr[128];
    int rc;

    if (json == NULL || c == NULL) {
        DF_ERRF(e, "no configuration");
        return -1;
    }
    /* Windows 编辑器可能写入 UTF-8 BOM */
    if (len >= 3 && memcmp(json, "\xEF\xBB\xBF", 3) == 0) {
        json += 3;
        len -= 3;
    }
    d = df_json_parse(json, len, jerr, sizeof(jerr));
    if (d == NULL) {
        json_error(json, len, jerr, e);
        return -1;
    }
    t = malloc(sizeof(*t));
    if (t == NULL) {
        df_json_free(d);
        DF_ERRF(e, "out of memory");
        return -1;
    }
    df_config_defaults(t);
    rc = parse_root(df_json_root(d), t, e);
    df_json_free(d);
    if (rc == 0) {
        /* eal_argv 指向 eal_buf，拷贝后重新定位 */
        memcpy(c, t, sizeof(*c));
        for (int i = 0; i < c->eal_argc; i++)
            c->eal_argv[i] = c->eal_buf + (t->eal_argv[i] - t->eal_buf);
        c->eal_argv[c->eal_argc] = NULL;
    }
    memset(t->admin_token, 0, sizeof(t->admin_token));
    for (unsigned i = 0; i < DF_MAX_USER; i++)
        memset(t->users[i].token, 0, sizeof(t->users[i].token));
    free(t);
    return rc;
}

int df_config_load(const char *path, struct df_config *c, struct df_err *e)
{
    struct stat st;
    FILE *f;
    char *buf;
    size_t n;
    int rc;

    f = fopen(path, "rb");
    if (f == NULL) {
        DF_ERRF(e, "cannot open: %s", strerror(errno));
        return -1;
    }
    if (fstat(fileno(f), &st) < 0 || !S_ISREG(st.st_mode)) {
        DF_ERRF(e, "not a regular file");
        fclose(f);
        return -1;
    }
    if (st.st_size > (off_t)CFG_MAX_FILE) {
        DF_ERRF(e, "file too large (%lld bytes, max %u)", (long long)st.st_size, CFG_MAX_FILE);
        fclose(f);
        return -1;
    }
    buf = malloc((size_t)st.st_size + 1);
    if (buf == NULL) {
        DF_ERRF(e, "out of memory");
        fclose(f);
        return -1;
    }
    n = fread(buf, 1, (size_t)st.st_size, f);
    if (ferror(f) || n != (size_t)st.st_size) {
        DF_ERRF(e, "read error");
        free(buf);
        fclose(f);
        return -1;
    }
    fclose(f);
    buf[n] = '\0';
    rc = df_config_parse(buf, n, c, e);
    free(buf);
    return rc;
}
