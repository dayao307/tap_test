/* SPDX-License-Identifier: BSD-3-Clause */
/* REST 管理接口与配置持久化：鉴权、路由、各端点、日志回放与压缩。接口清单见 df_api.h。 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>

#include <rte_ethdev.h>

#include "ctrl/df_api.h"
#include "ctrl/df_journal.h"
#include "dp/df_worker.h"
#include "flow/df_flow.h"

#define LIST_DEF     100u
#define LIST_MAX     10000u
#define TOP_DEF      100u
#define TOP_MAX      10000u
#define DYN_DEF      1000u
#define DYN_MAX      100000u
#define SMALL_BODY   (64u * 1024)           /* 封装模板、用户配置的请求体上限 */
#define DEF_MAX_BODY ((size_t)64 << 20)     /* cfg.max_body 未设置时 */
#define MAX_SEG      8
#define SEG_LEN      128
#define RP_MAX_WARN  50                     /* 每个日志文件最多打印的回放告警 */
#define RULE_ID_MAX  0xfffffffeu

#define WHO_NONE  (-2)
#define WHO_ADMIN (-1)

/* ---------------- 通用工具 ---------------- */

static uint64_t mono_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static uint64_t real_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static unsigned api_nusers(const struct df_app *a)
{
    return a->sh.nusers > DF_MAX_USER ? DF_MAX_USER : a->sh.nusers;
}

static unsigned api_nworkers(const struct df_app *a)
{
    return a->nworkers > DF_MAX_WORKERS ? DF_MAX_WORKERS : a->nworkers;
}

/* 定长字符数组里的字符串：必须在数组内以 NUL 结尾 */
static const char *fixed_str(const char *s, size_t cap)
{
    return memchr(s, '\0', cap) != NULL && s[0] != '\0' ? s : NULL;
}
#define FIXED(arr) fixed_str((arr), sizeof(arr))

static const char *user_name(const struct df_app *a, unsigned u)
{
    if (u >= a->cfg.nusers || u >= DF_MAX_USER)
        return NULL;
    return FIXED(a->cfg.users[u].name);
}

static int parse_u64(const char *s, uint64_t max, uint64_t *out)
{
    uint64_t v = 0;

    if (s == NULL || *s == '\0')
        return -1;
    for (; *s; s++) {
        unsigned d = (unsigned)(*s - '0');
        if (*s < '0' || *s > '9' || v > (UINT64_MAX - d) / 10)
            return -1;
        v = v * 10 + d;
    }
    if (v > max)
        return -1;
    *out = v;
    return 0;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* %XX 解码；拒绝 %00 和残缺的转义，输出放不下返回 -1 */
static int pct_decode(const char *in, size_t inlen, char *out, size_t outlen)
{
    size_t o = 0;

    for (size_t i = 0; i < inlen; i++) {
        char c = in[i];
        if (c == '%') {
            int h, l;
            if (i + 2 >= inlen || (h = hexval(in[i + 1])) < 0 || (l = hexval(in[i + 2])) < 0 ||
                (h | l) == 0)
                return -1;
            c = (char)(h << 4 | l);
            i += 2;
        }
        if (o + 1 >= outlen)
            return -1;
        out[o++] = c;
    }
    if (outlen == 0)
        return -1;
    out[o] = '\0';
    return 0;
}

/* 用户可以用下标或名字引用 */
int df_app_user(const struct df_app *a, const char *s)
{
    unsigned n;
    size_t l;
    uint64_t v;

    if (a == NULL || s == NULL || (l = strlen(s)) == 0)
        return -1;
    n = api_nusers(a);
    if (l <= 3 && parse_u64(s, 999, &v) == 0 && v < n)
        return (int)v;
    for (unsigned u = 0; u < n; u++) {
        const char *nm = user_name(a, u);
        if (nm && strcmp(nm, s) == 0)
            return (int)u;
    }
    return -1;
}

/* ---------------- 名字解析 ---------------- */

static int nm_port(void *ctx, const char *name)
{
    const struct df_app *a = ctx;
    unsigned n = DF_MIN(a->sh.nports, DF_MAX_PORTS);

    for (unsigned i = 0; i < n; i++) {
        const char *p = FIXED(a->sh.port_name[i]);
        if (p && strcmp(p, name) == 0) {
            /* 只收不发的输入口不能作为输出（配置里没有 tx:true）；测试环境没有端口配置时不检查 */
            if (i < a->cfg.nports && !a->cfg.ports[i].tx)
                return -1;
            return (int)i;
        }
    }
    return -1;
}

static int nm_group(void *ctx, const char *name)
{
    const struct df_app *a = ctx;
    unsigned n = DF_MIN(a->sh.ngroups, DF_MAX_GROUPS);

    for (unsigned i = 0; i < n; i++) {
        const char *g = FIXED(a->sh.grp[i].name);
        if (g && strcmp(g, name) == 0)
            return (int)i;
    }
    return -1;
}

static int nm_encap(void *ctx, unsigned user, const char *name)
{
    const struct df_app *a = ctx;
    return a->store ? df_store_encap_id(a->store, user, name) : -1;
}

static const char *nm_port_name(void *ctx, unsigned idx)
{
    const struct df_app *a = ctx;
    return idx < DF_MIN(a->sh.nports, DF_MAX_PORTS) ? FIXED(a->sh.port_name[idx]) : NULL;
}

static const char *nm_group_name(void *ctx, unsigned idx)
{
    const struct df_app *a = ctx;
    return idx < DF_MIN(a->sh.ngroups, DF_MAX_GROUPS) ? FIXED(a->sh.grp[idx].name) : NULL;
}

static const char *nm_encap_name(void *ctx, unsigned user, unsigned id)
{
    const struct df_app *a = ctx;
    return a->store ? df_store_encap_name(a->store, user, id) : NULL;
}

struct df_names df_app_names(struct df_app *a)
{
    struct df_names nm = {a, nm_port, nm_group, nm_encap, nm_port_name, nm_group_name, nm_encap_name};
    return nm;
}

/* ---------------- 请求上下文与响应 ---------------- */

struct api_req {
    struct df_app            *a;
    const struct df_http_req *rq;
    struct df_http_resp      *rs;
    struct df_jw             *w;
    int                       who;      /* WHO_ADMIN 或用户下标 */
    unsigned                  u;        /* 路径里的用户 */
    unsigned                  nseg;
    char                      seg[MAX_SEG][SEG_LEN];
    char                    (*sub)[SEG_LEN];   /* /users/{u} 之后的段 */
    unsigned                  nsub;
    struct df_jdoc           *doc;
    const struct df_jval     *body;
};

static void reply_err(struct df_http_resp *rs, int status, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

static void reply_err(struct df_http_resp *rs, int status, const char *fmt, ...)
{
    char msg[512];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    df_jw_free(&rs->body);
    df_jw_init(&rs->body);
    rs->status = status;
    df_jw_obj(&rs->body);
    df_jw_kstr(&rs->body, "error", msg);
    df_jw_obj_end(&rs->body);
}

/* df_store 的错误码 -> HTTP 状态 */
static int st_of(int rc)
{
    switch (rc) {
    case -ENOENT: return 404;
    case -EEXIST: case -ENOSPC: return 409;
    case -ENOMEM: return 500;
    default: return 400;
    }
}

/* 日志、错误消息里引用路径时去掉不可打印字符 */
static const char *printable(const char *s, char *out, size_t outlen)
{
    size_t i = 0;

    for (; s[i] && i + 1 < outlen; i++)
        out[i] = (unsigned char)s[i] >= 0x20 && (unsigned char)s[i] < 0x7f ? s[i] : '?';
    out[i] = '\0';
    return out;
}

static void w_double(struct df_jw *w, const char *k, double v)
{
    char b[48];
    int n = snprintf(b, sizeof(b), "%.3f", isfinite(v) ? v : 0.0);

    df_jw_key(w, k);
    df_jw_raw(w, b, (size_t)n);
}

/* 通用 JSON 值序列化（回放时保存请求体用） */
static void jv_write(struct df_jw *w, const struct df_jval *v, int depth)
{
    char b[48];

    if (depth > 64) {
        df_jw_null(w);
        return;
    }
    switch (v->type) {
    case DF_JFALSE: df_jw_bool(w, 0); break;
    case DF_JTRUE: df_jw_bool(w, 1); break;
    case DF_JNUM:
        if (v->is_int) {
            df_jw_int(w, v->inum);
        } else if (isfinite(v->u.num)) {
            int n = snprintf(b, sizeof(b), "%.17g", v->u.num);
            df_jw_raw(w, b, (size_t)n);
        } else {
            df_jw_null(w);
        }
        break;
    case DF_JSTR:
        df_jw_strn(w, v->u.str, v->n);
        break;
    case DF_JARR:
        df_jw_arr(w);
        for (uint32_t i = 0; i < v->n; i++)
            jv_write(w, &v->u.kids[i], depth + 1);
        df_jw_arr_end(w);
        break;
    case DF_JOBJ:
        df_jw_obj(w);
        for (uint32_t i = 0; i < v->n; i++) {
            df_jw_key(w, v->u.kids[i].key ? v->u.kids[i].key : "");
            jv_write(w, &v->u.kids[i], depth + 1);
        }
        df_jw_obj_end(w);
        break;
    default: df_jw_null(w); break;
    }
}

static char *jv_dup(const struct df_jval *v)
{
    struct df_jw w;
    char *s = NULL;

    df_jw_init(&w);
    jv_write(&w, v, 0);
    if (!w.oom && w.buf)
        s = strdup(w.buf);
    df_jw_free(&w);
    return s;
}

/* ---------------- 查询参数与请求体 ---------------- */

/* 取查询参数并解码：1 存在，0 不存在，-1 编码非法或太长 */
static int qget(const struct df_http_req *rq, const char *key, char *out, size_t outlen)
{
    char raw[sizeof(rq->query)];

    if (!df_http_query(rq, key, raw, sizeof(raw)))
        return 0;
    return pct_decode(raw, strlen(raw), out, outlen) < 0 ? -1 : 1;
}

/* 无符号整数参数，不存在时取 def */
static int qnum(const struct df_http_req *rq, const char *key, uint64_t def, uint64_t max,
                uint64_t *out)
{
    char v[32];
    int r = qget(rq, key, v, sizeof(v));

    if (r == 0) {
        *out = def;
        return 0;
    }
    return r < 0 ? -1 : parse_u64(v, max, out);
}

static int qflag(const struct df_http_req *rq, const char *key, int *on)
{
    char v[16];
    int r = qget(rq, key, v, sizeof(v));

    *on = 0;
    if (r == 0)
        return 0;
    if (r < 0)
        return -1;
    if (v[0] == '\0' || strcmp(v, "1") == 0 || strcasecmp(v, "true") == 0 || strcasecmp(v, "yes") == 0) {
        *on = 1;
        return 0;
    }
    return strcmp(v, "0") == 0 || strcasecmp(v, "false") == 0 || strcasecmp(v, "no") == 0 ? 0 : -1;
}

/* 解析请求体；allow_empty 时空请求体得到 q->body == NULL */
static int need_body(struct api_req *q, int allow_empty)
{
    const char *b = q->rq->body;
    size_t n = b ? q->rq->body_len : 0, k = 0;
    char err[160];

    while (k < n && (b[k] == ' ' || b[k] == '\t' || b[k] == '\r' || b[k] == '\n'))
        k++;
    if (k == n) {
        if (allow_empty)
            return 0;
        reply_err(q->rs, 400, "request body (JSON) required");
        return -1;
    }
    q->doc = df_json_parse(b, n, err, sizeof(err));
    if (q->doc == NULL) {
        reply_err(q->rs, 400, "invalid JSON: %s", err);
        return -1;
    }
    q->body = df_json_root(q->doc);
    return 0;
}

static int need_object(struct api_req *q)
{
    if (q->body == NULL || q->body->type != DF_JOBJ) {
        reply_err(q->rs, 400, "request body must be a JSON object");
        return -1;
    }
    return 0;
}

/* 规则号：数字或数字字符串，1..4294967294 */
static int jv_id(const struct df_jval *v, uint32_t *id)
{
    uint64_t x;

    if (v == NULL)
        return -1;
    if (v->type == DF_JNUM) {
        if (!v->is_int || v->inum < 1 || v->inum > (int64_t)RULE_ID_MAX)
            return -1;
        *id = (uint32_t)v->inum;
        return 0;
    }
    if (v->type == DF_JSTR && v->n == strlen(v->u.str) && parse_u64(v->u.str, RULE_ID_MAX, &x) == 0 &&
        x != 0) {
        *id = (uint32_t)x;
        return 0;
    }
    return -1;
}

static int jv_prio(const struct df_jval *v, uint32_t *p)
{
    if (v == NULL || v->type != DF_JNUM || !v->is_int || v->inum < 0 || v->inum > (int64_t)DF_PRIO_MAX)
        return -1;
    *p = (uint32_t)v->inum;
    return 0;
}

static int jv_ids(const struct df_jval *arr, uint32_t **out, uint32_t *n, struct df_err *e)
{
    uint32_t *ids;

    if (arr == NULL || arr->type != DF_JARR) {
        DF_ERRF(e, "\"ids\" must be an array of rule ids");
        return -1;
    }
    ids = malloc(sizeof(uint32_t) * (arr->n ? arr->n : 1));
    if (ids == NULL) {
        DF_ERRF(e, "out of memory");
        return -1;
    }
    for (uint32_t i = 0; i < arr->n; i++)
        if (jv_id(&arr->u.kids[i], &ids[i]) < 0) {
            DF_ERRF(e, "ids[%u] is not a valid rule id (1..%u)", i, RULE_ID_MAX);
            free(ids);
            return -1;
        }
    *out = ids;
    *n = arr->n;
    return 0;
}

static int rule_id_arg(struct api_req *q, const char *s, uint32_t *id)
{
    uint64_t v;
    char pb[64];

    if (parse_u64(s, RULE_ID_MAX, &v) < 0 || v == 0) {
        reply_err(q->rs, 400, "bad rule id '%s'", printable(s, pb, sizeof(pb)));
        return -1;
    }
    *id = (uint32_t)v;
    return 0;
}

/* ---------------- 持久化日志行 ---------------- */

static int jr_on(const struct df_app *a, unsigned u)
{
    return !a->replaying && u < DF_MAX_USER && a->jr[u] != NULL;
}

static void jl_begin(struct df_jw *w, const char *op)
{
    df_jw_obj(w);
    df_jw_kstr(w, "op", op);
}

static void jl_end(struct df_jw *w)
{
    df_jw_obj_end(w);
    df_jw_raw(w, "\n", 1);     /* 顶层值之间不加逗号 */
}

static void jl_ids(struct df_jw *w, const char *op, const uint32_t *ids, uint32_t n)
{
    jl_begin(w, op);
    if (n == 1) {
        df_jw_kuint(w, "id", ids[0]);
    } else {
        df_jw_key(w, "ids");
        df_jw_arr(w);
        for (uint32_t i = 0; i < n; i++)
            df_jw_uint(w, ids[i]);
        df_jw_arr_end(w);
    }
    jl_end(w);
}

/* 写日志；失败时修改已经生效，返回 500 提示管理员修复存储后做一次快照 */
static int persist(struct api_req *q, struct df_jw *jl)
{
    struct df_err e = {{0}};

    if (!jr_on(q->a, q->u) || jl->len == 0)
        return 0;
    if (jl->oom)
        snprintf(e.msg, sizeof(e.msg), "out of memory building journal record");
    else if (df_journal_append(q->a->jr[q->u], jl->buf, jl->len, &e) == 0)
        return 0;
    DF_ERR("api: user %u: journal write failed: %s", q->u, e.msg);
    reply_err(q->rs, 500, "change applied but not persisted: %s (fix the storage, then POST /api/v1/snapshot)",
              e.msg);
    return -1;
}

/* ---------------- 核心操作（REST 与日志回放共用） ---------------- */

/* 回放上下文；为 NULL 表示来自 REST 请求：整批成功或整批失败。回放时逐条尽力执行 */
struct rp_ctx {
    struct df_app *a;
    unsigned       u;
    const char    *path;
    uint64_t       lineno;
    uint64_t       problems;
};

static void rp_warn(struct rp_ctx *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static void rp_warn(struct rp_ctx *c, const char *fmt, ...)
{
    char msg[400], clean[400];
    va_list ap;

    if (++c->problems > RP_MAX_WARN)
        return;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    /* 日志文件内容不可信：去掉控制字符再打印 */
    DF_WARN("journal %s:%llu: %s", c->path, (unsigned long long)c->lineno, printable(msg, clean, sizeof(clean)));
    if (c->problems == RP_MAX_WARN)
        DF_WARN("journal %s: too many problems, further ones are not logged", c->path);
}

/*
 * 添加规则。v 为单个规则对象、规则数组或 {"rules":[...]}。
 * REST：先全部解析，再逐条添加，失败时撤销本次已加的；返回 0 或 HTTP 状态码。
 * jl 非空时写入一行 {"op":"add","rule(s)":...}（规范化 JSON）；*ids_out 返回添加成功的规则号。
 */
static int op_add(struct df_app *a, unsigned u, const struct df_jval *v, struct rp_ctx *rp,
                  struct df_jw *jl, uint32_t **ids_out, uint32_t *nadded, struct df_err *e)
{
    struct df_names nm = df_app_names(a);
    const struct df_jval *arr = NULL;
    struct df_rule_in *r = NULL;
    uint32_t *ids = NULL, n, done = 0;
    struct df_err pe;
    int st = 0;

    *nadded = 0;
    if (v->type == DF_JARR) {
        arr = v;
    } else if (v->type == DF_JOBJ && df_json_get(v, "rules")) {
        arr = df_json_get(v, "rules");
        if (arr->type != DF_JARR) {
            DF_ERRF(e, "\"rules\" must be an array");
            return 400;
        }
    } else if (v->type != DF_JOBJ) {
        DF_ERRF(e, "body must be a rule object, an array of rules or {\"rules\":[...]}");
        return 400;
    }
    n = arr ? arr->n : 1;
    if (n == 0) {
        DF_ERRF(e, "no rules in request");
        return 400;
    }
#define RULE_AT(i) (arr ? &arr->u.kids[(i)] : v)
    r = malloc(sizeof(*r));
    ids = malloc(sizeof(uint32_t) * n);
    if (r == NULL || ids == NULL) {
        DF_ERRF(e, "out of memory");
        st = 500;
        goto out;
    }
    if (rp == NULL) {
        /* 第一遍：全部解析通过才开始添加 */
        for (uint32_t i = 0; i < n; i++)
            if (df_rule_from_json(RULE_AT(i), u, &nm, r, &pe) < 0) {
                DF_ERRF(e, "rule #%u: %.200s", i + 1, pe.msg);
                st = 400;
                goto out;
            }
    }
    if (jl) {
        jl_begin(jl, "add");
        df_jw_key(jl, n == 1 ? "rule" : "rules");
        if (n != 1)
            df_jw_arr(jl);
    }
    for (uint32_t i = 0; i < n; i++) {
        int rc;

        memset(&pe, 0, sizeof(pe));
        if (df_rule_from_json(RULE_AT(i), u, &nm, r, &pe) < 0) {
            if (rp) {
                rp_warn(rp, "rule #%u skipped: %s", i + 1, pe.msg);
                continue;
            }
            DF_ERRF(e, "rule #%u: %.200s", i + 1, pe.msg);
            st = 400;
            goto undo;
        }
        rc = df_store_add(a->store, u, r, &pe);
        if (rc < 0) {
            if (rp) {
                rp_warn(rp, "rule %u skipped: %s", r->rule_id, pe.msg);
                continue;
            }
            DF_ERRF(e, "rule #%u (id %u): %.200s", i + 1, r->rule_id, pe.msg);
            st = st_of(rc);
            goto undo;
        }
        ids[done++] = r->rule_id;
        if (jl)
            df_rule_to_json(jl, r, u, &nm);
    }
#undef RULE_AT
    if (jl) {
        if (n != 1)
            df_jw_arr_end(jl);
        jl_end(jl);
    }
    *nadded = done;
    if (ids_out) {
        *ids_out = ids;
        ids = NULL;
    }
    goto out;
undo:
    /* 非精确规则还在暂存态，删除即撤销；精确规则立即删除 */
    while (done)
        df_store_del(a->store, u, ids[--done], NULL);
out:
    free(ids);
    free(r);
    return st;
}

static int cmp_u32(const void *x, const void *y)
{
    uint32_t a = *(const uint32_t *)x, b = *(const uint32_t *)y;
    return a < b ? -1 : a > b;
}

/* 删除规则。REST：先检查全部存在且不重复，再删除 */
static int op_del(struct df_app *a, unsigned u, const uint32_t *ids, uint32_t n, struct rp_ctx *rp,
                  uint32_t *ndel, struct df_err *e)
{
    struct df_err pe;
    uint32_t done = 0;

    *ndel = 0;
    if (rp == NULL) {
        uint32_t *s;
        uint8_t stt;

        for (uint32_t i = 0; i < n; i++)
            if (df_store_get(a->store, u, ids[i], NULL, &stt) < 0 || stt == DF_RS_DEL) {
                DF_ERRF(e, "rule %u not found", ids[i]);
                return 404;
            }
        s = malloc(sizeof(uint32_t) * (n ? n : 1));
        if (s == NULL) {
            DF_ERRF(e, "out of memory");
            return 500;
        }
        memcpy(s, ids, sizeof(uint32_t) * n);
        qsort(s, n, sizeof(uint32_t), cmp_u32);
        for (uint32_t i = 1; i < n; i++)
            if (s[i] == s[i - 1]) {
                DF_ERRF(e, "duplicate rule id %u", s[i]);
                free(s);
                return 400;
            }
        free(s);
    }
    for (uint32_t i = 0; i < n; i++) {
        int rc = df_store_del(a->store, u, ids[i], &pe);
        if (rc < 0) {
            if (rp) {
                rp_warn(rp, "delete rule %u: %s", ids[i], pe.msg);
                continue;
            }
            DF_ERRF(e, "rule %u: %.200s", ids[i], pe.msg);
            *ndel = done;
            return st_of(rc);
        }
        done++;
    }
    *ndel = done;
    return 0;
}

/*
 * 改优先级。REST：先检查全部规则存在、优先级合法，再一次性生效。
 * 返回 500 表示优先级已生效但 ACL 重编译失败（仍需写日志）。
 */
static int op_prio(struct df_app *a, unsigned u, uint32_t *ids, uint32_t *prios, uint32_t n,
                   struct rp_ctx *rp, struct df_err *e)
{
    struct df_err pe = {{0}};
    uint32_t k = 0;

    for (uint32_t i = 0; i < n; i++) {
        if (df_store_get(a->store, u, ids[i], NULL, NULL) < 0 || prios[i] > DF_PRIO_MAX) {
            if (rp) {
                rp_warn(rp, "priority of rule %u skipped: no such rule or bad priority", ids[i]);
                continue;
            }
            if (prios[i] > DF_PRIO_MAX)
                DF_ERRF(e, "rule %u: priority must be 0..%u", ids[i], DF_PRIO_MAX);
            else
                DF_ERRF(e, "rule %u not found", ids[i]);
            return prios[i] > DF_PRIO_MAX ? 400 : 404;
        }
        ids[k] = ids[i];
        prios[k] = prios[i];
        k++;
    }
    if (k && df_store_prio_batch(a->store, u, ids, prios, k, &pe) < 0) {
        if (rp)
            rp_warn(rp, "priority change: %s", pe.msg);
        DF_ERRF(e, "priority applied but rebuild failed: %.200s", pe.msg);
        return 500;
    }
    return 0;
}

static const char *const ef_names[] = {
    [DF_EF_DEV] = "dev", [DF_EF_SLOT] = "slot", [DF_EF_IN_PORT] = "in_port",
    [DF_EF_RULE_ID] = "rule_id", [DF_EF_USER] = "user", [DF_EF_ORIG_LEN] = "orig_len",
    [DF_EF_TS_SEC] = "ts_sec", [DF_EF_SESS_HASH] = "sess_hash", [DF_EF_LEN_FROM] = "len_from",
    [DF_EF_IPV4_CSUM] = "ipv4_csum",
};

/* 封装模板的 JSON（与 df_encap_from_json 互逆）；id 非 0 时带上编号和长度 */
static void w_encap(struct df_jw *w, unsigned id, const char *name, const struct df_encap *en)
{
    static const char hx[] = "0123456789abcdef";
    char hex[DF_ENCAP_MAX_LEN * 2 + 1];
    unsigned len = DF_MIN(en->len, DF_ENCAP_MAX_LEN), nf = DF_MIN(en->nfields, DF_ENCAP_MAX_FIELDS);

    for (unsigned i = 0; i < len; i++) {
        hex[2 * i] = hx[en->bytes[i] >> 4];
        hex[2 * i + 1] = hx[en->bytes[i] & 15];
    }
    hex[2 * len] = '\0';
    df_jw_obj(w);
    if (id)
        df_jw_kuint(w, "id", id);
    df_jw_kstr(w, "name", name);
    if (id)
        df_jw_kuint(w, "len", len);
    df_jw_kstr(w, "hex", hex);
    df_jw_key(w, "fields");
    df_jw_arr(w);
    for (unsigned i = 0; i < nf; i++) {
        unsigned f = en->f[i].field;
        if (f >= DF_ARRAY_SIZE(ef_names) || ef_names[f] == NULL)
            continue;
        df_jw_obj(w);
        df_jw_kstr(w, "field", ef_names[f]);
        df_jw_kuint(w, "off", en->f[i].off);
        if (f != DF_EF_IPV4_CSUM) {
            df_jw_kuint(w, "width", en->f[i].width);
            if (en->f[i].arg)
                df_jw_kuint(w, "arg", en->f[i].arg);
        }
        df_jw_obj_end(w);
    }
    df_jw_arr_end(w);
    df_jw_obj_end(w);
}

static int name_ok(const struct df_jval *v)
{
    if (v == NULL || v->type != DF_JSTR || v->n == 0 || v->n >= 32 || strlen(v->u.str) != v->n)
        return 0;
    for (uint32_t i = 0; i < v->n; i++)
        if ((unsigned char)v->u.str[i] < 0x20 || v->u.str[i] == 0x7f)
            return 0;
    return 1;
}

/* 新建封装模板；text 为要保存的请求体（NULL 时由 v 序列化） */
static int op_encap(struct df_app *a, unsigned u, const struct df_jval *v, const char *text, int *idp,
                    struct df_err *e)
{
    const struct df_jval *nv = df_json_get(v, "name");
    struct df_err pe = {{0}};
    struct df_encap en;
    char *copy;
    int id;

    if (v->type != DF_JOBJ) {
        DF_ERRF(e, "encap must be an object");
        return 400;
    }
    if (!name_ok(nv)) {
        DF_ERRF(e, "encap needs \"name\": 1..31 printable bytes");
        return 400;
    }
    if (df_store_encap_id(a->store, u, nv->u.str) > 0) {
        DF_ERRF(e, "encap '%s' already exists (templates are immutable)", nv->u.str);
        return 409;
    }
    if (df_encap_from_json(v, &en, &pe) < 0) {
        DF_ERRF(e, "encap '%s': %.200s", nv->u.str, pe.msg);
        return 400;
    }
    copy = text ? strdup(text) : jv_dup(v);
    if (copy == NULL) {
        DF_ERRF(e, "out of memory");
        return 500;
    }
    id = df_store_add_encap(a->store, u, nv->u.str, &en, &pe);
    if (id <= 0 || id > DF_MAX_ENCAPS) {
        free(copy);
        DF_ERRF(e, "%s", pe.msg);
        return id < 0 ? st_of(id) : 500;
    }
    free(a->encap_body[u][id]);
    a->encap_body[u][id] = copy;
    *idp = id;
    return 0;
}

static const struct df_action *cur_default(const struct df_app *a, unsigned u)
{
    static const struct df_action drop;
    const struct df_user_sh *us = &a->sh.u[u];

    return us->act && us->default_act < DF_MAX_ACTIONS ? &us->act[us->default_act] : &drop;
}

/* 用户配置的规范化 JSON：{"enabled":..,"default_action":{..}} */
static void w_config(struct df_jw *w, struct df_app *a, unsigned u)
{
    struct df_names nm = df_app_names(a);

    df_jw_obj(w);
    df_jw_kbool(w, "enabled", a->sh.u[u].enabled);
    df_jw_key(w, "default_action");
    df_action_to_json(w, cur_default(a, u), u, &nm);
    df_jw_obj_end(w);
}

/* 用户配置。REST：任一项非法则整体不生效；回放：能用的部分照常生效 */
static int op_config(struct df_app *a, unsigned u, const struct df_jval *v, struct rp_ctx *rp,
                     struct df_err *e)
{
    struct df_names nm = df_app_names(a);
    const struct df_jval *en, *da;
    struct df_action act;
    struct df_err pe = {{0}};
    struct df_jw w;
    int rc;

    if (v == NULL || v->type != DF_JOBJ) {
        DF_ERRF(e, "config must be an object");
        return 400;
    }
    for (uint32_t i = 0; i < v->n; i++)
        if (strcmp(v->u.kids[i].key, "enabled") != 0 && strcmp(v->u.kids[i].key, "default_action") != 0) {
            if (rp) {
                rp_warn(rp, "unknown config key '%.64s' ignored", v->u.kids[i].key);
                continue;
            }
            DF_ERRF(e, "unknown config key '%.64s' (allowed: enabled, default_action)", v->u.kids[i].key);
            return 400;
        }
    en = df_json_get(v, "enabled");
    if (en && en->type != DF_JTRUE && en->type != DF_JFALSE) {
        DF_ERRF(e, "\"enabled\" must be true or false");
        return 400;
    }
    da = df_json_get(v, "default_action");
    if (da) {
        rc = df_action_from_json(da, u, &nm, &act, &pe);
        if (rc == 0)
            rc = df_store_set_default(a->store, u, &act, &pe);
        if (rc < 0 && rp) {
            rp_warn(rp, "default_action ignored: %s", pe.msg);
        } else if (rc < 0) {
            DF_ERRF(e, "default_action: %.200s", pe.msg);
            return st_of(rc) == 404 ? 400 : st_of(rc);
        }
    }
    if (en)
        df_store_set_enabled(a->store, u, en->type == DF_JTRUE);
    df_jw_init(&w);
    w_config(&w, a, u);
    if (!w.oom && w.buf) {
        free(a->ucfg_body[u]);
        a->ucfg_body[u] = strdup(w.buf);
    }
    df_jw_free(&w);
    return 0;
}

/* ---------------- 系统端点 ---------------- */

#define WS(f) {#f, offsetof(struct df_wstats, f)}
static const struct {
    const char *name;
    size_t      off;
} ws_fields[] = {
    WS(rx_pkts), WS(rx_bytes), WS(tx_pkts), WS(tx_bytes), WS(anomaly), WS(nomatch),
    WS(drop_rule), WS(drop_nopayload), WS(drop_firstn), WS(drop_sample), WS(drop_tx),
    WS(drop_nombuf), WS(drop_action), WS(drop_nogroup), WS(copies), WS(flows_new),
    WS(flows_expired), WS(flows_full), WS(flows_evicted), WS(kw_scans), WS(kw_hits),
    WS(dyn_binds), WS(info_found), WS(reasm_used), WS(reasm_fail), WS(frag_restored),
    WS(frag_unknown), WS(nf_records), WS(nf_drops), WS(drop_jumbo), WS(cyc_busy), WS(cyc_total),
};
#undef WS
#define NWS DF_ARRAY_SIZE(ws_fields)

/* worker 计数由 worker 线程写，这里允许读到瞬时值 */
static void ws_add(const struct df_worker *wk, uint64_t *v, uint64_t *txp)
{
    const struct df_wstats *st = df_worker_stats(wk);

    for (size_t i = 0; i < NWS; i++)
        v[i] += __atomic_load_n((const uint64_t *)((const char *)st + ws_fields[i].off), __ATOMIC_RELAXED);
    for (unsigned p = 0; p < DF_MAX_PORTS; p++)
        txp[p] += __atomic_load_n(&st->tx_port[p], __ATOMIC_RELAXED);
}

static void ws_write(struct df_jw *w, const uint64_t *v, const uint64_t *txp, unsigned nports)
{
    uint64_t busy = 0, total = 0;

    for (size_t i = 0; i < NWS; i++) {
        df_jw_kuint(w, ws_fields[i].name, v[i]);
        if (strcmp(ws_fields[i].name, "cyc_busy") == 0)
            busy = v[i];
        else if (strcmp(ws_fields[i].name, "cyc_total") == 0)
            total = v[i];
    }
    /* 启动以来的平均负载（千分比）；实时负载取两次查询的差值计算 */
    df_jw_kuint(w, "load_permille", total ? busy * 1000 / total : 0);
    df_jw_key(w, "tx_port");
    df_jw_arr(w);
    for (unsigned p = 0; p < nports; p++)
        df_jw_uint(w, txp[p]);
    df_jw_arr_end(w);
}

static uint32_t user_total(const struct df_store *s, unsigned u)
{
    uint32_t t = 0;
    for (uint8_t ty = DF_RT_EXACT; ty <= DF_RT_COMBO; ty++)
        t += df_store_count(s, u, ty);
    return t;
}

static void w_user_brief(struct df_jw *w, const struct df_app *a, unsigned u, int counts)
{
    const char *nm = user_name(a, u);

    df_jw_obj(w);
    df_jw_kuint(w, "index", u);
    if (nm)
        df_jw_kstr(w, "name", nm);
    else
        df_jw_kstr(w, "name", "");
    df_jw_kbool(w, "enabled", a->sh.u[u].enabled);
    df_jw_kuint(w, "pending", df_store_pending(a->store, u));
    df_jw_key(w, "rules");
    if (counts) {
        df_jw_obj(w);
        for (uint8_t ty = DF_RT_EXACT; ty <= DF_RT_COMBO; ty++)
            df_jw_kuint(w, df_rule_type_name(ty), df_store_count(a->store, u, ty));
        df_jw_kuint(w, "total", user_total(a->store, u));
        df_jw_obj_end(w);
    } else {
        df_jw_uint(w, user_total(a->store, u));
    }
    df_jw_obj_end(w);
}

static uint64_t uptime_ms(const struct df_app *a)
{
    uint64_t now;
    struct timespec ts;

    if (a->start_ms == 0)
        return 0;
    if (a->start_ms >= 1000000000000ull) {          /* UNIX 毫秒 */
        now = real_ms();
    } else {                                         /* 单调时钟毫秒 */
        clock_gettime(CLOCK_MONOTONIC, &ts);
        now = (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
    }
    return now > a->start_ms ? now - a->start_ms : 0;
}

static void h_status(struct api_req *q)
{
    struct df_app *a = q->a;
    struct df_jw *w = q->w;
    unsigned nports = DF_MIN(a->sh.nports, DF_MAX_PORTS), nw = api_nworkers(a), nwk = 0;
    uint64_t sum[NWS], txp[DF_MAX_PORTS], flows = 0, cap = 0, rec, pkts, errs;

    memset(sum, 0, sizeof(sum));
    memset(txp, 0, sizeof(txp));
    for (unsigned i = 0; i < nw; i++) {
        struct df_flow_tbl *t;
        if (a->w[i] == NULL)
            continue;
        nwk++;
        ws_add(a->w[i], sum, txp);
        t = df_worker_flows(a->w[i]);
        if (t) {
            flows += df_flow_count(t);
            cap += df_flow_capacity(t);
        }
    }
    df_jw_obj(w);
    df_jw_kstr(w, "version", DF_VERSION);
    df_jw_kuint(w, "start_ms", a->start_ms);
    df_jw_kuint(w, "uptime_s", uptime_ms(a) / 1000);
    df_jw_key(w, "ports");
    df_jw_arr(w);
    for (unsigned i = 0; i < nports; i++) {
        const char *pn = FIXED(a->sh.port_name[i]);
        struct rte_eth_stats es;

        df_jw_obj(w);
        df_jw_kuint(w, "index", i);
        df_jw_kstr(w, "name", pn ? pn : "");
        df_jw_kuint(w, "port_id", a->sh.port_id[i]);
        df_jw_kbool(w, "up", a->sh.port_up[i]);
        df_jw_kuint(w, "worker_tx_pkts", txp[i]);
        if (rte_eth_dev_is_valid_port(a->sh.port_id[i]) && rte_eth_stats_get(a->sh.port_id[i], &es) == 0) {
            df_jw_kuint(w, "ipackets", es.ipackets);
            df_jw_kuint(w, "opackets", es.opackets);
            df_jw_kuint(w, "ibytes", es.ibytes);
            df_jw_kuint(w, "obytes", es.obytes);
            df_jw_kuint(w, "imissed", es.imissed);
            df_jw_kuint(w, "ierrors", es.ierrors);
            df_jw_kuint(w, "oerrors", es.oerrors);
            df_jw_kuint(w, "rx_nombuf", es.rx_nombuf);
        }
        df_jw_obj_end(w);
    }
    df_jw_arr_end(w);
    df_jw_kuint(w, "workers", nwk);
    df_jw_key(w, "totals");
    df_jw_obj(w);
    ws_write(w, sum, txp, nports);
    df_jw_obj_end(w);
    df_jw_key(w, "flows");
    df_jw_obj(w);
    df_jw_kuint(w, "count", flows);
    df_jw_kuint(w, "capacity", cap);
    df_jw_obj_end(w);
    df_jw_key(w, "users");
    df_jw_arr(w);
    for (unsigned u = 0; u < api_nusers(a); u++)
        if (q->who == WHO_ADMIN || q->who == (int)u)
            w_user_brief(w, a, u, 1);
    df_jw_arr_end(w);
    df_jw_key(w, "store");
    df_jw_obj(w);
    df_jw_kuint(w, "commits", df_store_commits(a->store));
    df_jw_kuint(w, "last_build_us", df_store_last_build_us(a->store));
    df_jw_obj_end(w);
    df_nf_stats(a->nf, &rec, &pkts, &errs);
    df_jw_key(w, "netflow");
    df_jw_obj(w);
    df_jw_kbool(w, "enabled", a->nf != NULL);
    df_jw_kuint(w, "records", rec);
    df_jw_kuint(w, "packets", pkts);
    df_jw_kuint(w, "errors", errs);
    df_jw_obj_end(w);
    df_jw_kuint(w, "dispatch_drops", a->disp_drops);
    df_jw_kbool(w, "persistent", a->cfg.data_dir[0] != '\0');
    df_jw_obj_end(w);
}

static void h_workers(struct api_req *q)
{
    struct df_app *a = q->a;
    struct df_jw *w = q->w;
    unsigned nports = DF_MIN(a->sh.nports, DF_MAX_PORTS);

    df_jw_obj(w);
    df_jw_key(w, "workers");
    df_jw_arr(w);
    for (unsigned i = 0; i < api_nworkers(a); i++) {
        uint64_t v[NWS], txp[DF_MAX_PORTS];
        struct df_flow_tbl *t;

        if (a->w[i] == NULL)
            continue;
        memset(v, 0, sizeof(v));
        memset(txp, 0, sizeof(txp));
        ws_add(a->w[i], v, txp);
        t = df_worker_flows(a->w[i]);
        df_jw_obj(w);
        df_jw_kuint(w, "index", i);
        df_jw_kuint(w, "lcore", a->worker_lcore[i]);
        df_jw_kuint(w, "now", df_worker_now(a->w[i]));
        df_jw_kuint(w, "flows", t ? df_flow_count(t) : 0);
        df_jw_kuint(w, "flow_capacity", t ? df_flow_capacity(t) : 0);
        ws_write(w, v, txp, nports);
        df_jw_obj_end(w);
    }
    df_jw_arr_end(w);
    df_jw_obj_end(w);
}

static void h_users(struct api_req *q)
{
    df_jw_obj(q->w);
    df_jw_key(q->w, "users");
    df_jw_arr(q->w);
    for (unsigned u = 0; u < api_nusers(q->a); u++)
        w_user_brief(q->w, q->a, u, 0);
    df_jw_arr_end(q->w);
    df_jw_obj_end(q->w);
}

/* ---------------- 用户端点 ---------------- */

static void h_user(struct api_req *q)
{
    struct df_app *a = q->a;
    struct df_jw *w = q->w;
    unsigned u = q->u;
    const char *nm = user_name(a, u);

    df_jw_obj(w);
    df_jw_kuint(w, "index", u);
    df_jw_kstr(w, "name", nm ? nm : "");
    df_jw_kbool(w, "enabled", a->sh.u[u].enabled);
    df_jw_kuint(w, "pending", df_store_pending(a->store, u));
    df_jw_key(w, "rules");
    df_jw_obj(w);
    for (uint8_t ty = DF_RT_EXACT; ty <= DF_RT_COMBO; ty++) {
        df_jw_key(w, df_rule_type_name(ty));
        df_jw_obj(w);
        df_jw_kuint(w, "count", df_store_count(a->store, u, ty));
        if (ty == DF_RT_EXACT) {
            df_jw_kuint(w, "limit_v4", df_store_limit(a->store, u, ty, DF_AF_V4));
            df_jw_kuint(w, "limit_v6", df_store_limit(a->store, u, ty, DF_AF_V6));
        } else {
            df_jw_kuint(w, "limit", df_store_limit(a->store, u, ty, 0));
        }
        df_jw_obj_end(w);
    }
    df_jw_kuint(w, "total", user_total(a->store, u));
    df_jw_obj_end(w);
    {
        struct df_names names = df_app_names(a);
        df_jw_key(w, "default_action");
        df_action_to_json(w, cur_default(a, u), u, &names);
    }
    df_jw_key(w, "encaps");
    df_jw_arr(w);
    for (unsigned id = 1; id <= DF_MAX_ENCAPS; id++) {
        const char *en = df_store_encap_name(a->store, u, id);
        if (en == NULL)
            continue;
        df_jw_obj(w);
        df_jw_kuint(w, "id", id);
        df_jw_kstr(w, "name", en);
        df_jw_obj_end(w);
    }
    df_jw_arr_end(w);
    df_jw_obj_end(w);
}

static void h_config(struct api_req *q)
{
    struct df_err e = {{0}};
    struct df_jw jl;
    int st;

    if (q->rq->body_len > SMALL_BODY) {
        reply_err(q->rs, 413, "config body larger than %u bytes", SMALL_BODY);
        return;
    }
    if (need_body(q, 0) < 0 || need_object(q) < 0)
        return;
    st = op_config(q->a, q->u, q->body, NULL, &e);
    if (st) {
        reply_err(q->rs, st, "%s", e.msg);
        return;
    }
    df_jw_init(&jl);
    if (jr_on(q->a, q->u)) {
        jl_begin(&jl, "config");
        df_jw_key(&jl, "body");
        w_config(&jl, q->a, q->u);
        jl_end(&jl);
    }
    if (persist(q, &jl) == 0) {
        df_jw_obj(q->w);
        df_jw_kbool(q->w, "ok", 1);
        df_jw_key(q->w, "config");
        w_config(q->w, q->a, q->u);
        df_jw_obj_end(q->w);
    }
    df_jw_free(&jl);
}

static double commit_ms(struct df_app *a, unsigned u, int *rc, struct df_err *e)
{
    uint64_t t0 = mono_us();

    *rc = df_store_commit(a->store, u, e);
    return (double)(mono_us() - t0) / 1000.0;
}

static void h_rules_add(struct api_req *q)
{
    struct df_app *a = q->a;
    unsigned u = q->u;
    struct df_err e = {{0}};
    struct df_jw jl;
    uint32_t *ids = NULL, n = 0;
    int commit, st, rc = 0, jon = jr_on(a, u);
    double ms = 0;

    if (qflag(q->rq, "commit", &commit) < 0) {
        reply_err(q->rs, 400, "commit must be 0/1/true/false");
        return;
    }
    if (need_body(q, 0) < 0)
        return;
    df_jw_init(&jl);
    st = op_add(a, u, q->body, NULL, jon ? &jl : NULL, &ids, &n, &e);
    if (st) {
        reply_err(q->rs, st, "%s", e.msg);
        goto out;
    }
    if (commit) {
        ms = commit_ms(a, u, &rc, &e);
        if (rc < 0) {
            /* 提交失败：撤销本次添加的规则，整批不生效 */
            for (uint32_t k = n; k-- > 0;)
                df_store_del(a->store, u, ids[k], NULL);
            reply_err(q->rs, rc == -ENOMEM ? 500 : 400, "commit failed, none of the %u rules were added: %s",
                      n, e.msg);
            goto out;
        }
        if (jon) {
            jl_begin(&jl, "commit");
            jl_end(&jl);
        }
    }
    if (persist(q, &jl) < 0)
        goto out;
    df_jw_obj(q->w);
    df_jw_kuint(q->w, "added", n);
    df_jw_kbool(q->w, "committed", commit);
    if (commit)
        w_double(q->w, "build_ms", ms);
    df_jw_kuint(q->w, "pending", df_store_pending(a->store, u));
    df_jw_obj_end(q->w);
out:
    free(ids);
    df_jw_free(&jl);
}

static const char *state_name(uint8_t st)
{
    return st == DF_RS_LIVE ? "live" : st == DF_RS_ADD ? "pending_add" : st == DF_RS_DEL ? "pending_delete" : "free";
}

/* 规则对象后面拼上额外字段（extra 为若干 "k":v，不含花括号） */
static void w_rule_ext(struct df_jw *w, const struct df_rule_in *r, unsigned u, const struct df_names *nm,
                       const char *extra)
{
    size_t el = strlen(extra);
    struct df_jw t;
    char *s;

    df_jw_init(&t);
    df_rule_to_json(&t, r, u, nm);
    if (t.oom || t.buf == NULL || t.len < 2 || t.buf[t.len - 1] != '}') {
        w->oom = 1;
        df_jw_free(&t);
        return;
    }
    s = malloc(t.len + el + 2);
    if (s == NULL) {
        w->oom = 1;
        df_jw_free(&t);
        return;
    }
    memcpy(s, t.buf, t.len - 1);
    s[t.len - 1] = t.len > 2 ? ',' : ' ';
    memcpy(s + t.len, extra, el);
    s[t.len + el] = '}';
    df_jw_raw(w, s, t.len + el + 1);
    free(s);
    df_jw_free(&t);
}

static void h_rules_list(struct api_req *q)
{
    struct df_app *a = q->a;
    struct df_names nm = df_app_names(a);
    struct df_rule_in *r;
    char tb[16], extra[48];
    uint64_t off, lim, skipped = 0, out = 0;
    uint32_t cursor = 0, total;
    uint8_t stt;
    int type = 0, has;

    has = qget(q->rq, "type", tb, sizeof(tb));
    if (has < 0 || (has > 0 && tb[0] && (type = df_rule_type_parse(tb)) < 0)) {
        reply_err(q->rs, 400, "type must be exact/mask/keyword/host/url/sni/combo");
        return;
    }
    if (qnum(q->rq, "offset", 0, UINT32_MAX, &off) < 0 || qnum(q->rq, "limit", LIST_DEF, UINT64_MAX, &lim) < 0) {
        reply_err(q->rs, 400, "offset and limit must be non-negative integers");
        return;
    }
    if (lim > LIST_MAX)
        lim = LIST_MAX;
    total = type ? df_store_count(a->store, q->u, (uint8_t)type) : user_total(a->store, q->u);
    r = malloc(sizeof(*r));
    if (r == NULL) {
        reply_err(q->rs, 500, "out of memory");
        return;
    }
    df_jw_obj(q->w);
    df_jw_kuint(q->w, "total", total);
    df_jw_kuint(q->w, "offset", off);
    df_jw_kuint(q->w, "limit", lim);
    df_jw_key(q->w, "rules");
    df_jw_arr(q->w);
    while (out < lim && df_store_next(a->store, q->u, &cursor, (uint8_t)type, skipped < off ? NULL : r, &stt)) {
        if (skipped < off) {
            skipped++;
            continue;
        }
        snprintf(extra, sizeof(extra), "\"state\":\"%s\"", state_name(stt));
        w_rule_ext(q->w, r, q->u, &nm, extra);
        out++;
    }
    df_jw_arr_end(q->w);
    df_jw_obj_end(q->w);
    free(r);
}

/* 规则命中计数；规则不存在返回 -1 */
static int rule_cnt(const struct df_app *a, unsigned u, uint32_t id, uint32_t *local, struct df_rule_cnt *c)
{
    const struct df_user_sh *us = &a->sh.u[u];
    uint32_t ridx = df_store_ridx(a->store, u, id), i = df_ridx_local(ridx);

    memset(c, 0, sizeof(*c));
    if (!df_ridx_valid(ridx) || us->cnt == NULL || i > us->max_rules)
        return -1;
    c->pkts = __atomic_load_n(&us->cnt[i].pkts, __ATOMIC_RELAXED);
    c->bytes = __atomic_load_n(&us->cnt[i].bytes, __ATOMIC_RELAXED);
    c->last_ts = __atomic_load_n(&us->cnt[i].last_ts, __ATOMIC_RELAXED);
    if (local)
        *local = i;
    return 0;
}

static void h_rule_get(struct api_req *q)
{
    struct df_names nm = df_app_names(q->a);
    struct df_rule_cnt c;
    struct df_rule_in *r;
    char extra[160];
    uint32_t id;
    uint8_t stt;

    if (rule_id_arg(q, q->sub[2], &id) < 0)
        return;
    r = malloc(sizeof(*r));
    if (r == NULL) {
        reply_err(q->rs, 500, "out of memory");
        return;
    }
    if (df_store_get(q->a->store, q->u, id, r, &stt) < 0) {
        reply_err(q->rs, 404, "rule %u not found", id);
        free(r);
        return;
    }
    rule_cnt(q->a, q->u, id, NULL, &c);
    snprintf(extra, sizeof(extra), "\"state\":\"%s\",\"stats\":{\"pkts\":%llu,\"bytes\":%llu,\"last_hit\":%u}",
             state_name(stt), (unsigned long long)c.pkts, (unsigned long long)c.bytes, c.last_ts);
    w_rule_ext(q->w, r, q->u, &nm, extra);
    free(r);
}

/* 删除后按需提交，并写日志、回复 */
static void del_finish(struct api_req *q, const uint32_t *ids, uint32_t n, int commit)
{
    struct df_err e = {{0}};
    struct df_jw jl;
    double ms = 0;
    int rc = 0, jon = jr_on(q->a, q->u);

    if (commit)
        ms = commit_ms(q->a, q->u, &rc, &e);
    df_jw_init(&jl);
    if (jon) {
        jl_ids(&jl, "del", ids, n);
        if (commit && rc == 0) {
            jl_begin(&jl, "commit");
            jl_end(&jl);
        }
    }
    if (persist(q, &jl) == 0) {
        if (rc < 0) {
            reply_err(q->rs, rc == -ENOMEM ? 500 : 400, "%u rules deleted (pending) but commit failed: %s", n,
                      e.msg);
        } else {
            df_jw_obj(q->w);
            df_jw_kuint(q->w, "deleted", n);
            df_jw_kbool(q->w, "committed", commit);
            if (commit)
                w_double(q->w, "build_ms", ms);
            df_jw_kuint(q->w, "pending", df_store_pending(q->a->store, q->u));
            df_jw_obj_end(q->w);
        }
    }
    df_jw_free(&jl);
}

static void h_rule_del(struct api_req *q)
{
    struct df_err e = {{0}};
    uint32_t id, n;
    int commit, st;

    if (rule_id_arg(q, q->sub[2], &id) < 0)
        return;
    if (qflag(q->rq, "commit", &commit) < 0) {
        reply_err(q->rs, 400, "commit must be 0/1/true/false");
        return;
    }
    st = op_del(q->a, q->u, &id, 1, NULL, &n, &e);
    if (st) {
        reply_err(q->rs, st, "%s", e.msg);
        return;
    }
    del_finish(q, &id, 1, commit);
}

static void h_rules_delete(struct api_req *q)
{
    struct df_err e = {{0}};
    uint32_t *ids = NULL, n = 0, done = 0;
    int commit, st;

    if (qflag(q->rq, "commit", &commit) < 0) {
        reply_err(q->rs, 400, "commit must be 0/1/true/false");
        return;
    }
    if (need_body(q, 0) < 0 || need_object(q) < 0)
        return;
    if (jv_ids(df_json_get(q->body, "ids"), &ids, &n, &e) < 0) {
        reply_err(q->rs, 400, "%s", e.msg);
        return;
    }
    if (n == 0) {
        reply_err(q->rs, 400, "\"ids\" is empty");
        free(ids);
        return;
    }
    st = op_del(q->a, q->u, ids, n, NULL, &done, &e);
    if (st && done == 0) {
        reply_err(q->rs, st, "%s", e.msg);
    } else if (st) {
        /* 校验后仍失败（不应发生）：已删除的部分照常写日志 */
        del_finish(q, ids, done, 0);
        reply_err(q->rs, st, "only %u of %u rules deleted: %s", done, n, e.msg);
    } else {
        del_finish(q, ids, n, commit);
    }
    free(ids);
}

static void prio_finish(struct api_req *q, const uint32_t *ids, const uint32_t *prios, uint32_t n, int st,
                        const struct df_err *e)
{
    struct df_jw jl;

    df_jw_init(&jl);
    if (jr_on(q->a, q->u)) {
        jl_begin(&jl, "prio");
        if (n == 1) {
            df_jw_kuint(&jl, "id", ids[0]);
            df_jw_kuint(&jl, "prio", prios[0]);
        } else {
            df_jw_key(&jl, "items");
            df_jw_arr(&jl);
            for (uint32_t i = 0; i < n; i++) {
                df_jw_obj(&jl);
                df_jw_kuint(&jl, "id", ids[i]);
                df_jw_kuint(&jl, "prio", prios[i]);
                df_jw_obj_end(&jl);
            }
            df_jw_arr_end(&jl);
        }
        jl_end(&jl);
    }
    if (persist(q, &jl) == 0) {
        if (st) {
            reply_err(q->rs, st, "%s", e->msg);
        } else {
            df_jw_obj(q->w);
            df_jw_kuint(q->w, "updated", n);
            df_jw_obj_end(q->w);
        }
    }
    df_jw_free(&jl);
}

static void h_rule_prio(struct api_req *q)
{
    struct df_err e = {{0}};
    uint32_t id, prio;
    int st;

    if (rule_id_arg(q, q->sub[2], &id) < 0 || need_body(q, 0) < 0 || need_object(q) < 0)
        return;
    if (jv_prio(df_json_get(q->body, "prio"), &prio) < 0) {
        reply_err(q->rs, 400, "\"prio\" must be an integer 0..%u", DF_PRIO_MAX);
        return;
    }
    st = op_prio(q->a, q->u, &id, &prio, 1, NULL, &e);
    if (st && st != 500) {
        reply_err(q->rs, st, "%s", e.msg);
        return;
    }
    prio_finish(q, &id, &prio, 1, st, &e);
}

static void h_prio(struct api_req *q)
{
    const struct df_jval *items;
    struct df_err e = {{0}};
    uint32_t *ids = NULL, *prios = NULL, n;
    int st;

    if (need_body(q, 0) < 0 || need_object(q) < 0)
        return;
    items = df_json_get(q->body, "items");
    if (items == NULL || items->type != DF_JARR || items->n == 0) {
        reply_err(q->rs, 400, "\"items\" must be a non-empty array of {\"id\":..,\"prio\":..}");
        return;
    }
    n = items->n;
    ids = malloc(sizeof(uint32_t) * n);
    prios = malloc(sizeof(uint32_t) * n);
    if (ids == NULL || prios == NULL) {
        reply_err(q->rs, 500, "out of memory");
        goto out;
    }
    for (uint32_t i = 0; i < n; i++) {
        const struct df_jval *it = &items->u.kids[i];
        if (jv_id(df_json_get(it, "id"), &ids[i]) < 0 || jv_prio(df_json_get(it, "prio"), &prios[i]) < 0) {
            reply_err(q->rs, 400, "items[%u]: needs \"id\" 1..%u and \"prio\" 0..%u", i, RULE_ID_MAX, DF_PRIO_MAX);
            goto out;
        }
    }
    st = op_prio(q->a, q->u, ids, prios, n, NULL, &e);
    if (st && st != 500)
        reply_err(q->rs, st, "%s", e.msg);
    else
        prio_finish(q, ids, prios, n, st, &e);
out:
    free(ids);
    free(prios);
}

static void h_commit(struct api_req *q)
{
    struct df_err e = {{0}};
    struct df_jw jl;
    double ms;
    int rc;

    ms = commit_ms(q->a, q->u, &rc, &e);
    if (rc < 0) {
        reply_err(q->rs, rc == -ENOMEM ? 500 : 400, "commit failed: %s", e.msg);
        return;
    }
    df_jw_init(&jl);
    if (jr_on(q->a, q->u)) {
        jl_begin(&jl, "commit");
        jl_end(&jl);
    }
    if (persist(q, &jl) == 0) {
        df_jw_obj(q->w);
        df_jw_kbool(q->w, "ok", 1);
        w_double(q->w, "build_ms", ms);
        df_jw_kuint(q->w, "commits", df_store_commits(q->a->store));
        df_jw_obj_end(q->w);
    }
    df_jw_free(&jl);
}

static void h_rollback(struct api_req *q)
{
    uint32_t pend = df_store_pending(q->a->store, q->u);
    struct df_jw jl;

    df_store_rollback(q->a->store, q->u);
    df_jw_init(&jl);
    if (jr_on(q->a, q->u)) {
        jl_begin(&jl, "rollback");
        jl_end(&jl);
    }
    if (persist(q, &jl) == 0) {
        df_jw_obj(q->w);
        df_jw_kbool(q->w, "ok", 1);
        df_jw_kuint(q->w, "discarded", pend);
        df_jw_obj_end(q->w);
    }
    df_jw_free(&jl);
}

/* ---------------- 命中统计 ---------------- */

struct hit {
    uint32_t id;
    uint32_t last;
    uint64_t pkts, bytes;
    uint8_t  type;
};

static int hit_lt(const struct hit *x, const struct hit *y)
{
    return x->pkts < y->pkts || (x->pkts == y->pkts && x->id > y->id);
}

static int hit_cmp_desc(const void *x, const void *y)
{
    const struct hit *a = x, *b = y;
    return hit_lt(a, b) ? 1 : hit_lt(b, a) ? -1 : 0;
}

/* 小顶堆：保留命中数最大的 cap 条 */
static void heap_push(struct hit *h, uint32_t *n, uint32_t cap, const struct hit *x)
{
    uint32_t i;

    if (*n < cap) {
        i = (*n)++;
        while (i && hit_lt(x, &h[(i - 1) / 2])) {
            h[i] = h[(i - 1) / 2];
            i = (i - 1) / 2;
        }
        h[i] = *x;
        return;
    }
    if (cap == 0 || !hit_lt(&h[0], x))
        return;
    i = 0;
    for (;;) {
        uint32_t l = 2 * i + 1, m = i;
        const struct hit *cur = x;
        if (l < *n && hit_lt(&h[l], cur)) {
            m = l;
            cur = &h[l];
        }
        if (l + 1 < *n && hit_lt(&h[l + 1], cur))
            m = l + 1;
        if (m == i)
            break;
        h[i] = h[m];
        i = m;
    }
    h[i] = *x;
}

static void w_hit(struct df_jw *w, const struct hit *h)
{
    df_jw_obj(w);
    df_jw_kuint(w, "id", h->id);
    df_jw_kstr(w, "type", df_rule_type_name(h->type));
    df_jw_kuint(w, "pkts", h->pkts);
    df_jw_kuint(w, "bytes", h->bytes);
    df_jw_kuint(w, "last_hit", h->last);
    df_jw_obj_end(w);
}

static void h_stats_ids(struct api_req *q, char *list)
{
    const struct df_user_sh *us = &q->a->sh.u[q->u];
    struct df_jw miss;
    char *tok, *save = NULL, pb[64];

    df_jw_init(&miss);
    df_jw_arr(&miss);
    df_jw_obj(q->w);
    df_jw_key(q->w, "stats");
    df_jw_arr(q->w);
    for (tok = strtok_r(list, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        struct df_rule_cnt c;
        struct hit h;
        uint64_t v;
        uint32_t li;

        if (parse_u64(tok, RULE_ID_MAX, &v) < 0 || v == 0) {
            reply_err(q->rs, 400, "bad rule id '%s' in ids", printable(tok, pb, sizeof(pb)));
            df_jw_free(&miss);
            return;
        }
        if (rule_cnt(q->a, q->u, (uint32_t)v, &li, &c) < 0) {
            df_jw_uint(&miss, v);
            continue;
        }
        h.id = (uint32_t)v;
        h.pkts = c.pkts;
        h.bytes = c.bytes;
        h.last = c.last_ts;
        h.type = us->meta ? us->meta[li].type : 0;
        w_hit(q->w, &h);
    }
    df_jw_arr_end(q->w);
    df_jw_arr_end(&miss);
    df_jw_key(q->w, "missing");
    df_jw_raw(q->w, miss.buf ? miss.buf : "[]", miss.buf ? miss.len : 2);
    df_jw_obj_end(q->w);
    if (miss.oom)
        q->w->oom = 1;
    df_jw_free(&miss);
}

static void h_stats(struct api_req *q)
{
    struct df_app *a = q->a;
    const struct df_user_sh *us = &a->sh.u[q->u];
    char list[sizeof(q->rq->query)], tv[4];
    uint64_t top, tp = 0, tb = 0, nr = 0;
    uint32_t cursor = 0, nh = 0;
    struct hit *heap;
    uint8_t stt;
    int has_ids = qget(q->rq, "ids", list, sizeof(list));

    if (has_ids < 0) {
        reply_err(q->rs, 400, "bad ids");
        return;
    }
    if (has_ids && qget(q->rq, "top", tv, sizeof(tv)) != 0) {
        reply_err(q->rs, 400, "use either ids or top, not both");
        return;
    }
    if (has_ids) {
        h_stats_ids(q, list);
        return;
    }
    if (qnum(q->rq, "top", TOP_DEF, TOP_MAX, &top) < 0) {
        reply_err(q->rs, 400, "top must be 0..%u", TOP_MAX);
        return;
    }
    heap = malloc(sizeof(*heap) * (top ? top : 1));
    if (heap == NULL) {
        reply_err(q->rs, 500, "out of memory");
        return;
    }
    /* 游标就是规则下标；用 df_store_ridx 复核，不一致时跳过 */
    while (df_store_next(a->store, q->u, &cursor, 0, NULL, &stt)) {
        struct hit h;
        if (us->meta == NULL || us->cnt == NULL || cursor > us->max_rules)
            break;
        h.id = us->meta[cursor].rule_id;
        if (df_store_ridx(a->store, q->u, h.id) != df_ridx(q->u, cursor))
            continue;
        h.type = us->meta[cursor].type;
        h.pkts = __atomic_load_n(&us->cnt[cursor].pkts, __ATOMIC_RELAXED);
        h.bytes = __atomic_load_n(&us->cnt[cursor].bytes, __ATOMIC_RELAXED);
        h.last = __atomic_load_n(&us->cnt[cursor].last_ts, __ATOMIC_RELAXED);
        nr++;
        tp += h.pkts;
        tb += h.bytes;
        if (h.pkts)
            heap_push(heap, &nh, (uint32_t)top, &h);
    }
    qsort(heap, nh, sizeof(*heap), hit_cmp_desc);
    df_jw_obj(q->w);
    df_jw_kuint(q->w, "rules", nr);
    df_jw_kuint(q->w, "total_pkts", tp);
    df_jw_kuint(q->w, "total_bytes", tb);
    df_jw_key(q->w, "stats");
    df_jw_arr(q->w);
    for (uint32_t i = 0; i < nh; i++)
        w_hit(q->w, &heap[i]);
    df_jw_arr_end(q->w);
    df_jw_obj_end(q->w);
    free(heap);
}

static void cnt_zero(struct df_rule_cnt *c)
{
    __atomic_store_n(&c->pkts, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&c->bytes, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&c->last_ts, 0, __ATOMIC_RELAXED);
}

static void h_stats_clear(struct api_req *q)
{
    const struct df_user_sh *us = &q->a->sh.u[q->u];
    const struct df_jval *iv = NULL;
    struct df_err e = {{0}};
    uint32_t *ids = NULL, n = 0, cleared = 0;

    if (need_body(q, 1) < 0)
        return;
    if (q->body) {
        if (need_object(q) < 0)
            return;
        iv = df_json_get(q->body, "ids");
    }
    if (us->cnt == NULL) {
        reply_err(q->rs, 500, "rule counters not allocated");
        return;
    }
    if (iv) {
        if (jv_ids(iv, &ids, &n, &e) < 0) {
            reply_err(q->rs, 400, "%s", e.msg);
            return;
        }
        for (uint32_t i = 0; i < n; i++) {
            struct df_rule_cnt c;
            uint32_t li;
            if (rule_cnt(q->a, q->u, ids[i], &li, &c) == 0) {
                cnt_zero(&us->cnt[li]);
                cleared++;
            }
        }
        free(ids);
    } else {
        for (uint32_t i = 1; i <= us->max_rules; i++)
            cnt_zero(&us->cnt[i]);
        cleared = user_total(q->a->store, q->u);
    }
    df_jw_obj(q->w);
    df_jw_kuint(q->w, "cleared", cleared);
    df_jw_obj_end(q->w);
}

/* ---------------- 动态规则 ---------------- */

struct dyn_ent {
    struct df_fkey key;
    uint32_t       rule_id, remain;
    uint64_t       pkts, bytes;
    uint8_t        swapped;
};

/* 控制线程读 worker 的流表：值可能是瞬时的，但所有下标都先检查 */
static int dyn_read(const struct df_user_sh *us, unsigned u, const struct df_flow *f, uint32_t now,
                    struct dyn_ent *d)
{
    uint32_t r = __atomic_load_n(&f->dyn[u], __ATOMIC_RELAXED);
    uint16_t inc = __atomic_load_n(&f->dyn_inc[u], __ATOMIC_RELAXED);
    uint32_t exp = __atomic_load_n(&f->dyn_exp[u], __ATOMIC_RELAXED), li;
    const struct df_rule_meta *mt;

    if (!df_ridx_valid(r) || df_ridx_user(r) != u || us->meta == NULL)
        return -1;
    li = df_ridx_local(r);
    if (li > us->max_rules)
        return -1;
    mt = &us->meta[li];
    if (mt->inc != inc || exp < now)
        return -1;
    memcpy(&d->key, &f->key, sizeof(d->key));
    if (d->key.family != DF_AF_V4 && d->key.family != DF_AF_V6)
        return -1;
    d->swapped = f->init_swapped != 0;
    d->rule_id = mt->rule_id;
    d->remain = exp - now;
    d->pkts = f->pkts[0] + f->pkts[1];
    d->bytes = f->bytes[0] + f->bytes[1];
    return 0;
}

static void w_dyn(struct df_jw *w, unsigned wi, const struct dyn_ent *d)
{
    char sa[INET6_ADDRSTRLEN], da[INET6_ADDRSTRLEN];
    int af = d->key.family == DF_AF_V6 ? AF_INET6 : AF_INET;
    /* init_swapped：发起方在规范化 key 的 b 侧 */
    const uint8_t *src = d->swapped ? d->key.b : d->key.a, *dst = d->swapped ? d->key.a : d->key.b;

    inet_ntop(af, src, sa, sizeof(sa));
    inet_ntop(af, dst, da, sizeof(da));
    df_jw_obj(w);
    df_jw_kuint(w, "worker", wi);
    df_jw_kuint(w, "rule", d->rule_id);
    df_jw_kuint(w, "family", d->key.family);
    df_jw_kuint(w, "proto", d->key.proto);
    df_jw_kstr(w, "sip", sa);
    df_jw_kuint(w, "sport", d->swapped ? d->key.pb : d->key.pa);
    df_jw_kstr(w, "dip", da);
    df_jw_kuint(w, "dport", d->swapped ? d->key.pa : d->key.pb);
    df_jw_kuint(w, "remaining_s", d->remain);
    df_jw_kuint(w, "pkts", d->pkts);
    df_jw_kuint(w, "bytes", d->bytes);
    df_jw_obj_end(w);
}

static void h_dyn_get(struct api_req *q)
{
    struct df_app *a = q->a;
    const struct df_user_sh *us = &a->sh.u[q->u];
    uint64_t lim, total = 0, out = 0;

    if (qnum(q->rq, "limit", DYN_DEF, UINT64_MAX, &lim) < 0) {
        reply_err(q->rs, 400, "limit must be a non-negative integer");
        return;
    }
    if (lim > DYN_MAX)
        lim = DYN_MAX;
    df_jw_obj(q->w);
    df_jw_key(q->w, "dynamic");
    df_jw_arr(q->w);
    for (unsigned wi = 0; wi < api_nworkers(a); wi++) {
        struct df_flow_tbl *t = a->w[wi] ? df_worker_flows(a->w[wi]) : NULL;
        uint32_t now, cap;

        if (t == NULL)
            continue;
        now = df_worker_now(a->w[wi]);
        cap = df_flow_capacity(t);
        for (int32_t i = df_flow_next(t, -1); i >= 0 && (uint32_t)i < cap; i = df_flow_next(t, i)) {
            struct dyn_ent d;
            if (dyn_read(us, q->u, df_flow_at(t, i), now, &d) < 0)
                continue;
            total++;
            if (out < lim) {
                w_dyn(q->w, wi, &d);
                out++;
            }
        }
    }
    df_jw_arr_end(q->w);
    df_jw_kuint(q->w, "total", total);
    df_jw_kbool(q->w, "truncated", total > out);
    df_jw_obj_end(q->w);
}

static void h_dyn_del(struct api_req *q)
{
    struct df_app *a = q->a;
    struct df_cmd c;
    uint64_t rule;
    unsigned queued = 0, failed = 0;

    if (qnum(q->rq, "rule", 0, RULE_ID_MAX, &rule) < 0) {
        reply_err(q->rs, 400, "rule must be a rule id");
        return;
    }
    memset(&c, 0, sizeof(c));
    c.op = DF_CMD_DYN_CLEAR_USER;
    c.user = (uint8_t)q->u;
    c.arg = (uint32_t)rule;
    for (unsigned wi = 0; wi < api_nworkers(a); wi++) {
        if (a->w[wi] == NULL)
            continue;
        if (df_worker_cmd(a->w[wi], &c) == 0)
            queued++;
        else
            failed++;
    }
    if (failed) {
        reply_err(q->rs, 500, "command queue full on %u of %u workers", failed, queued + failed);
        return;
    }
    df_jw_obj(q->w);
    df_jw_kbool(q->w, "ok", 1);
    df_jw_kuint(q->w, "queued", queued);
    df_jw_obj_end(q->w);
}

/* ---------------- 封装模板 ---------------- */

static void h_encaps_post(struct api_req *q)
{
    struct df_err e = {{0}};
    struct df_jw jl;
    char *text;
    int st, id = 0;

    if (q->rq->body_len > SMALL_BODY) {
        reply_err(q->rs, 413, "encap body larger than %u bytes", SMALL_BODY);
        return;
    }
    if (need_body(q, 0) < 0 || need_object(q) < 0)
        return;
    /* 合法 JSON 里的换行只可能是空白，换成空格后整个请求体可以放进日志的一行 */
    text = malloc(q->rq->body_len + 1);
    if (text == NULL) {
        reply_err(q->rs, 500, "out of memory");
        return;
    }
    for (size_t i = 0; i < q->rq->body_len; i++)
        text[i] = q->rq->body[i] == '\n' || q->rq->body[i] == '\r' ? ' ' : q->rq->body[i];
    text[q->rq->body_len] = '\0';
    st = op_encap(q->a, q->u, q->body, text, &id, &e);
    if (st) {
        reply_err(q->rs, st, "%s", e.msg);
        free(text);
        return;
    }
    df_jw_init(&jl);
    if (jr_on(q->a, q->u)) {
        jl_begin(&jl, "encap");
        df_jw_key(&jl, "body");
        df_jw_raw(&jl, text, strlen(text));
        jl_end(&jl);
    }
    if (persist(q, &jl) == 0) {
        df_jw_obj(q->w);
        df_jw_kuint(q->w, "id", (uint64_t)id);
        df_jw_kstr(q->w, "name", df_store_encap_name(q->a->store, q->u, (unsigned)id));
        df_jw_obj_end(q->w);
    }
    df_jw_free(&jl);
    free(text);
}

static void h_encaps_get(struct api_req *q)
{
    const struct df_user_sh *us = &q->a->sh.u[q->u];

    df_jw_obj(q->w);
    df_jw_key(q->w, "encaps");
    df_jw_arr(q->w);
    for (unsigned id = 1; id <= DF_MAX_ENCAPS && us->encap; id++) {
        const char *nm = df_store_encap_name(q->a->store, q->u, id);
        if (nm)
            w_encap(q->w, id, nm, &us->encap[id]);
    }
    df_jw_arr_end(q->w);
    df_jw_obj_end(q->w);
}

/* ---------------- 快照（日志压缩） ---------------- */

static void snap_rule(struct df_jw *w, const struct df_rule_in *r, unsigned u, const struct df_names *nm)
{
    jl_begin(w, "add");
    df_jw_key(w, "rule");
    df_rule_to_json(w, r, u, nm);
    jl_end(w);
}

/* 当前状态写成日志：封装模板、用户配置、已发布规则 + commit、未提交的暂存操作 */
static int snap_build(struct df_app *a, unsigned u, struct df_jw *w, uint64_t *lines)
{
    struct df_names nm = df_app_names(a);
    const struct df_user_sh *us = &a->sh.u[u];
    struct df_rule_in *r = malloc(sizeof(*r));
    uint32_t cur;
    uint8_t stt;

    if (r == NULL)
        return -1;
    *lines = 0;
    for (unsigned id = 1; id <= DF_MAX_ENCAPS && us->encap; id++) {
        const char *en = df_store_encap_name(a->store, u, id);
        if (en == NULL)
            continue;
        jl_begin(w, "encap");
        df_jw_key(w, "body");
        if (a->encap_body[u][id])
            df_jw_raw(w, a->encap_body[u][id], strlen(a->encap_body[u][id]));
        else
            w_encap(w, 0, en, &us->encap[id]);
        jl_end(w);
        (*lines)++;
    }
    jl_begin(w, "config");
    df_jw_key(w, "body");
    w_config(w, a, u);
    jl_end(w);
    (*lines)++;
    for (cur = 0; df_store_next(a->store, u, &cur, 0, r, &stt);)
        if (stt == DF_RS_LIVE || stt == DF_RS_DEL) {
            snap_rule(w, r, u, &nm);
            (*lines)++;
        }
    jl_begin(w, "commit");
    jl_end(w);
    (*lines)++;
    for (cur = 0; df_store_next(a->store, u, &cur, 0, r, &stt);)
        if (stt == DF_RS_ADD) {
            snap_rule(w, r, u, &nm);
            (*lines)++;
        }
    for (cur = 0; df_store_next(a->store, u, &cur, 0, r, &stt);)
        if (stt == DF_RS_DEL) {
            jl_ids(w, "del", &r->rule_id, 1);
            (*lines)++;
        }
    free(r);
    return w->oom ? -1 : 0;
}

static void h_snapshot(struct api_req *q)
{
    struct df_app *a = q->a;
    unsigned n = api_nusers(a);
    uint64_t lines[DF_MAX_USER] = {0}, bytes[DF_MAX_USER] = {0};

    if (a->cfg.data_dir[0] == '\0') {
        reply_err(q->rs, 400, "persistence is disabled (data_dir is empty)");
        return;
    }
    for (unsigned u = 0; u < n; u++) {
        struct df_err e = {{0}};
        struct df_jw w;
        int rc;

        if (a->jr[u] == NULL) {
            reply_err(q->rs, 500, "user %u: journal is not open", u);
            return;
        }
        df_jw_init(&w);
        rc = snap_build(a, u, &w, &lines[u]);
        if (rc == 0)
            rc = df_journal_rewrite(a->jr[u], w.buf, w.len, &e);
        else
            snprintf(e.msg, sizeof(e.msg), "out of memory");
        bytes[u] = w.len;
        df_jw_free(&w);
        if (rc < 0) {
            DF_ERR("api: snapshot of user %u failed: %s", u, e.msg);
            reply_err(q->rs, 500, "snapshot of user %u failed: %s", u, e.msg);
            return;
        }
        DF_INFO("api: user %u journal compacted to %llu lines", u, (unsigned long long)lines[u]);
    }
    df_jw_obj(q->w);
    df_jw_kbool(q->w, "ok", 1);
    df_jw_key(q->w, "users");
    df_jw_arr(q->w);
    for (unsigned u = 0; u < n; u++) {
        df_jw_obj(q->w);
        df_jw_kuint(q->w, "index", u);
        df_jw_kuint(q->w, "lines", lines[u]);
        df_jw_kuint(q->w, "bytes", bytes[u]);
        df_jw_obj_end(q->w);
    }
    df_jw_arr_end(q->w);
    df_jw_obj_end(q->w);
}

/* ---------------- 日志回放 ---------------- */

/* "id": N 或 "ids": [...] */
static int rp_ids(struct rp_ctx *c, const struct df_jval *v, uint32_t **ids, uint32_t *n)
{
    const struct df_jval *one = df_json_get(v, "id");
    struct df_err e = {{0}};

    if (one) {
        *ids = malloc(sizeof(uint32_t));
        if (*ids == NULL || jv_id(one, *ids) < 0) {
            free(*ids);
            rp_warn(c, "bad \"id\"");
            return -1;
        }
        *n = 1;
        return 0;
    }
    if (jv_ids(df_json_get(v, "ids"), ids, n, &e) < 0) {
        rp_warn(c, "%s", e.msg);
        return -1;
    }
    return 0;
}

static int rp_prio(struct rp_ctx *c, const struct df_jval *v)
{
    const struct df_jval *items = df_json_get(v, "items");
    uint32_t *ids, *prios, n = items ? items->n : 1;
    struct df_err e = {{0}};
    int rc = 0;

    if (items && items->type != DF_JARR) {
        rp_warn(c, "\"items\" must be an array");
        return -1;
    }
    ids = malloc(sizeof(uint32_t) * (n ? n : 1));
    prios = malloc(sizeof(uint32_t) * (n ? n : 1));
    if (ids == NULL || prios == NULL) {
        rp_warn(c, "out of memory");
        rc = -1;
        goto out;
    }
    for (uint32_t i = 0; i < n; i++) {
        const struct df_jval *it = items ? &items->u.kids[i] : v;
        if (jv_id(df_json_get(it, "id"), &ids[i]) < 0 || jv_prio(df_json_get(it, "prio"), &prios[i]) < 0) {
            rp_warn(c, "bad priority item %u", i);
            rc = -1;
            goto out;
        }
    }
    op_prio(c->a, c->u, ids, prios, n, c, &e);
out:
    free(ids);
    free(prios);
    return rc;
}

static int replay_line(void *ctx, const char *line, size_t len, uint64_t lineno)
{
    struct rp_ctx *c = ctx;
    struct df_app *a = c->a;
    struct df_err e = {{0}};
    const struct df_jval *v, *x;
    struct df_jdoc *d;
    const char *op;
    char err[160];
    uint32_t *ids = NULL, n = 0;
    int rc = 0, id;

    c->lineno = lineno;
    d = df_json_parse(line, len, err, sizeof(err));
    if (d == NULL) {
        rp_warn(c, "corrupted line skipped (%s)", err);
        return -1;
    }
    v = df_json_root(d);
    op = df_json_str(v, "op", NULL);
    if (op == NULL) {
        rp_warn(c, "line without \"op\" skipped");
        rc = -1;
    } else if (strcmp(op, "add") == 0) {
        x = df_json_get(v, "rule");
        if (x == NULL)
            x = df_json_get(v, "rules");
        if (x == NULL || (x->type != DF_JOBJ && x->type != DF_JARR)) {
            rp_warn(c, "add without \"rule\"/\"rules\" skipped");
            rc = -1;
        } else if (op_add(a, c->u, x, c, NULL, NULL, &n, &e) != 0) {
            rp_warn(c, "add skipped: %s", e.msg);
            rc = -1;
        } else if (n == 0) {
            rc = -1;
        }
    } else if (strcmp(op, "del") == 0) {
        if (rp_ids(c, v, &ids, &n) < 0)
            rc = -1;
        else
            op_del(a, c->u, ids, n, c, &n, &e);
    } else if (strcmp(op, "prio") == 0) {
        rc = rp_prio(c, v);
    } else if (strcmp(op, "commit") == 0) {
        if (df_store_commit(a->store, c->u, &e) < 0) {
            rp_warn(c, "commit failed: %s", e.msg);
            rc = -1;
        }
    } else if (strcmp(op, "rollback") == 0) {
        df_store_rollback(a->store, c->u);
    } else if (strcmp(op, "encap") == 0) {
        x = df_json_get(v, "body");
        if (x == NULL || op_encap(a, c->u, x, NULL, &id, &e) != 0) {
            rp_warn(c, "encap skipped: %s", x ? e.msg : "no body");
            rc = -1;
        }
    } else if (strcmp(op, "config") == 0) {
        x = df_json_get(v, "body");
        if (x == NULL || op_config(a, c->u, x, c, &e) != 0) {
            rp_warn(c, "config skipped: %s", x ? e.msg : "no body");
            rc = -1;
        }
    } else {
        rp_warn(c, "unknown op '%.32s' skipped", op);
        rc = -1;
    }
    free(ids);
    df_json_free(d);
    return rc;
}

static size_t replay_max_line(const struct df_app *a)
{
    size_t mb = a->cfg.max_body ? a->cfg.max_body : DEF_MAX_BODY;

    /* 一行最多是一个请求的规范化结果；规范化（端口名、默认字段）后可能比原文长几倍，留足余量 */
    return mb > SIZE_MAX / 32 ? SIZE_MAX / 2 : DF_MAX(mb * 16, (size_t)64 << 20);
}

static int replay_all(struct df_app *a, struct df_err *e)
{
    for (unsigned u = 0; u < api_nusers(a); u++) {
        struct rp_ctx c = {a, u, df_journal_path(a->jr[u]), 0, 0};
        struct df_journal_stats st = {0, 0};
        uint64_t t0 = mono_us();

        if (df_journal_replay(a->jr[u], replay_max_line(a), replay_line, &c, &st, e) < 0)
            return -1;
        if (st.lines)
            DF_INFO("journal %s: replayed %llu lines in %.1f ms, %llu skipped", c.path,
                    (unsigned long long)st.lines, (double)(mono_us() - t0) / 1000.0, (unsigned long long)st.bad);
        if (st.bad || c.problems)
            DF_WARN("journal %s: %llu lines skipped, %llu problems; POST /api/v1/snapshot rewrites a clean journal",
                    c.path, (unsigned long long)st.bad, (unsigned long long)c.problems);
    }
    return 0;
}

/* ---------------- 鉴权与路由 ---------------- */

/* 返回 WHO_ADMIN、用户下标或 WHO_NONE（*why 为原因） */
static int authenticate(const struct df_app *a, const char *hdr, const char **why)
{
    const char *admin = FIXED(a->cfg.admin_token), *p = hdr;
    char tok[256];
    size_t n;
    int who = WHO_NONE;

    if (admin == NULL)
        return WHO_ADMIN;                 /* 未配置管理员 token：不鉴权（仅测试/本机调试） */
    while (*p == ' ' || *p == '\t')
        p++;
    if (*p == '\0') {
        *why = "missing bearer token";
        return WHO_NONE;
    }
    if (strncasecmp(p, "bearer", 6) != 0 || (p[6] != ' ' && p[6] != '\t')) {
        *why = "authorization must be 'Bearer <token>'";
        return WHO_NONE;
    }
    p += 6;
    while (*p == ' ' || *p == '\t')
        p++;
    n = strnlen(p, sizeof(tok));
    while (n && (p[n - 1] == ' ' || p[n - 1] == '\t'))
        n--;
    *why = "invalid token";
    if (n == 0 || n >= sizeof(tok))
        return WHO_NONE;
    memcpy(tok, p, n);
    tok[n] = '\0';
    /* 每个 token 都比较一遍，不提前退出 */
    if (df_ct_equal(tok, admin))
        who = WHO_ADMIN;
    for (unsigned u = 0; u < api_nusers(a) && u < a->cfg.nusers; u++) {
        const char *ut = FIXED(a->cfg.users[u].token);
        if (ut && df_ct_equal(tok, ut) && who == WHO_NONE)
            who = (int)u;
    }
    return who;
}

typedef void (*api_fn)(struct api_req *q);

struct ep {
    api_fn get, post, put, del;
};

static const struct ep EP_STATUS = {h_status, NULL, NULL, NULL};
static const struct ep EP_WORKERS = {h_workers, NULL, NULL, NULL};
static const struct ep EP_USERS = {h_users, NULL, NULL, NULL};
static const struct ep EP_SNAPSHOT = {NULL, h_snapshot, NULL, NULL};
static const struct ep EP_USER = {h_user, NULL, NULL, NULL};
static const struct ep EP_CONFIG = {NULL, NULL, h_config, NULL};
static const struct ep EP_RULES = {h_rules_list, h_rules_add, NULL, NULL};
static const struct ep EP_RULES_DEL = {NULL, h_rules_delete, NULL, NULL};
static const struct ep EP_RULE = {h_rule_get, NULL, NULL, h_rule_del};
static const struct ep EP_RULE_PRIO = {NULL, NULL, h_rule_prio, NULL};
static const struct ep EP_PRIO = {NULL, h_prio, NULL, NULL};
static const struct ep EP_COMMIT = {NULL, h_commit, NULL, NULL};
static const struct ep EP_ROLLBACK = {NULL, h_rollback, NULL, NULL};
static const struct ep EP_STATS = {h_stats, NULL, NULL, NULL};
static const struct ep EP_STATS_CLEAR = {NULL, h_stats_clear, NULL, NULL};
static const struct ep EP_DYNAMIC = {h_dyn_get, NULL, NULL, h_dyn_del};
static const struct ep EP_ENCAPS = {h_encaps_get, h_encaps_post, NULL, NULL};

/* /users/{u} 之后的路径；s[0] 是 {u} */
static const struct ep *user_ep(char (*s)[SEG_LEN], unsigned n)
{
    static const struct {
        const char *name;
        const struct ep *ep;
    } one[] = {
        {"config", &EP_CONFIG}, {"rules", &EP_RULES}, {"prio", &EP_PRIO}, {"commit", &EP_COMMIT},
        {"rollback", &EP_ROLLBACK}, {"stats", &EP_STATS}, {"dynamic", &EP_DYNAMIC}, {"encaps", &EP_ENCAPS},
    };

    if (n == 1)
        return &EP_USER;
    if (n == 2) {
        for (size_t i = 0; i < DF_ARRAY_SIZE(one); i++)
            if (strcmp(s[1], one[i].name) == 0)
                return one[i].ep;
        return NULL;
    }
    if (n == 3 && strcmp(s[1], "rules") == 0)
        return strcmp(s[2], "delete") == 0 ? &EP_RULES_DEL : &EP_RULE;
    if (n == 3 && strcmp(s[1], "stats") == 0 && strcmp(s[2], "clear") == 0)
        return &EP_STATS_CLEAR;
    if (n == 4 && strcmp(s[1], "rules") == 0 && strcmp(s[3], "prio") == 0 && strcmp(s[2], "delete") != 0)
        return &EP_RULE_PRIO;
    return NULL;
}

static void dispatch(struct api_req *q, const struct ep *ep)
{
    const char *m = q->rq->method;
    char pb[128], mb[16];
    api_fn fn = NULL;

    if (strcmp(m, "GET") == 0)
        fn = ep->get;
    else if (strcmp(m, "POST") == 0)
        fn = ep->post;
    else if (strcmp(m, "PUT") == 0)
        fn = ep->put;
    else if (strcmp(m, "DELETE") == 0)
        fn = ep->del;
    if (fn == NULL) {
        reply_err(q->rs, 405, "method %s not allowed on %s", printable(m, mb, sizeof(mb)),
                  printable(q->rq->path, pb, sizeof(pb)));
        return;
    }
    fn(q);
}

/* 按 "/" 切分并解码；-1 没有这个端点，-2 编码非法 */
static int split_path(struct api_req *q)
{
    const char *p = q->rq->path, *end = memchr(p, '\0', sizeof(q->rq->path));

    if (end == NULL)
        return -1;
    while (p < end) {
        const char *s;
        while (p < end && *p == '/')
            p++;
        if (p == end)
            break;
        s = p;
        while (p < end && *p != '/')
            p++;
        if (q->nseg == MAX_SEG)
            return -1;
        if (pct_decode(s, (size_t)(p - s), q->seg[q->nseg], SEG_LEN) < 0)
            return (size_t)(p - s) >= SEG_LEN ? -1 : -2;
        q->nseg++;
    }
    return 0;
}

static void route(struct api_req *q)
{
    char (*s)[SEG_LEN] = q->seg + 2;
    unsigned n = q->nseg - 2;
    const struct ep *ep = NULL;
    char pb[128];
    int sys_user_ok = 0, u;

    if (n == 1 && strcmp(s[0], "status") == 0) {
        ep = &EP_STATUS;
        sys_user_ok = 1;
    } else if (n == 1 && strcmp(s[0], "workers") == 0) {
        ep = &EP_WORKERS;
    } else if (n == 1 && strcmp(s[0], "users") == 0) {
        ep = &EP_USERS;
    } else if (n == 1 && strcmp(s[0], "snapshot") == 0) {
        ep = &EP_SNAPSHOT;
    } else if (n >= 2 && strcmp(s[0], "users") == 0) {
        ep = user_ep(s + 1, n - 1);
        if (ep == NULL)
            goto not_found;
        u = df_app_user(q->a, s[1]);
        if (u < 0) {
            if (q->who == WHO_ADMIN)
                reply_err(q->rs, 404, "no such user '%s'", printable(s[1], pb, sizeof(pb)));
            else
                reply_err(q->rs, 403, "access to user '%s' denied", printable(s[1], pb, sizeof(pb)));
            return;
        }
        if (q->who != WHO_ADMIN && q->who != u) {
            reply_err(q->rs, 403, "token is not allowed to access user '%s'", printable(s[1], pb, sizeof(pb)));
            return;
        }
        q->u = (unsigned)u;
        q->sub = s + 1;
        q->nsub = n - 1;
        dispatch(q, ep);
        return;
    }
    if (ep == NULL)
        goto not_found;
    if (!sys_user_ok && q->who != WHO_ADMIN) {
        reply_err(q->rs, 403, "admin token required");
        return;
    }
    dispatch(q, ep);
    return;
not_found:
    reply_err(q->rs, 404, "no such endpoint: %s", printable(q->rq->path, pb, sizeof(pb)));
}

void df_api_handle(struct df_app *a, const struct df_http_req *rq, struct df_http_resp *rs)
{
    struct api_req *q;
    const char *why = "invalid token";
    char pb[128];
    int rc;

    rs->status = 200;
    if (!memchr(rq->method, '\0', sizeof(rq->method)) || !memchr(rq->path, '\0', sizeof(rq->path)) ||
        !memchr(rq->query, '\0', sizeof(rq->query)) || !memchr(rq->auth, '\0', sizeof(rq->auth))) {
        reply_err(rs, 400, "malformed request");
        return;
    }
    q = calloc(1, sizeof(*q));
    if (q == NULL) {
        reply_err(rs, 500, "out of memory");
        return;
    }
    q->a = a;
    q->rq = rq;
    q->rs = rs;
    q->w = &rs->body;
    q->who = authenticate(a, memchr(rq->auth, '\0', sizeof(rq->auth)) ? rq->auth : "", &why);
    if (q->who == WHO_NONE) {
        reply_err(rs, 401, "%s", why);
        goto out;
    }
    rc = split_path(q);
    if (rc == -2) {
        reply_err(rs, 400, "bad percent-encoding in path");
        goto out;
    }
    if (rc < 0 || q->nseg < 3 || strcmp(q->seg[0], "api") != 0 || strcmp(q->seg[1], "v1") != 0) {
        reply_err(rs, 404, "no such endpoint: %s",
                  printable(memchr(rq->path, '\0', sizeof(rq->path)) ? rq->path : "", pb, sizeof(pb)));
        goto out;
    }
    if (a->store == NULL) {
        reply_err(rs, 500, "rule store is not ready");
        goto out;
    }
    route(q);
out:
    if (strcmp(rq->method, "GET") != 0 || rs->status >= 500)
        DF_INFO("api: %s %s -> %d", printable(rq->method, pb, 16), printable(rq->path, pb + 16, sizeof(pb) - 16),
                rs->status);
    df_json_free(q->doc);
    free(q);
}

static void http_cb(void *ctx, const struct df_http_req *rq, struct df_http_resp *rs)
{
    df_api_handle(ctx, rq, rs);
}

int df_api_poll(struct df_app *a, int timeout_ms)
{
    if (a->http == NULL) {
        if (timeout_ms > 0) {
            struct timespec ts = {timeout_ms / 1000, (long)(timeout_ms % 1000) * 1000000L};
            nanosleep(&ts, NULL);
        }
        return 0;
    }
    return df_http_poll(a->http, timeout_ms, http_cb, a);
}

void df_api_close(struct df_app *a)
{
    df_http_close(a->http);
    a->http = NULL;
    for (unsigned u = 0; u < DF_MAX_USER; u++) {
        df_journal_close(a->jr[u]);
        a->jr[u] = NULL;
        for (unsigned id = 0; id <= DF_MAX_ENCAPS; id++) {
            free(a->encap_body[u][id]);
            a->encap_body[u][id] = NULL;
        }
        free(a->ucfg_body[u]);
        a->ucfg_body[u] = NULL;
    }
    a->replaying = 0;
}

/* mkdir -p，权限 0700 */
static int mkdir_p(const char *dir, struct df_err *e)
{
    char p[sizeof(((struct df_config *)0)->data_dir)];
    size_t n = strnlen(dir, sizeof(p));
    struct stat sb;

    if (n == 0 || n >= sizeof(p)) {
        DF_ERRF(e, "bad data_dir");
        return -1;
    }
    memcpy(p, dir, n + 1);
    for (size_t i = 1; i <= n; i++) {
        if (p[i] != '/' && p[i] != '\0')
            continue;
        p[i] = '\0';
        if (mkdir(p, 0700) < 0 && errno != EEXIST) {
            DF_ERRF(e, "mkdir %.200s: %s", p, strerror(errno));
            return -1;
        }
        p[i] = i < n ? '/' : '\0';
    }
    if (stat(dir, &sb) < 0 || !S_ISDIR(sb.st_mode)) {
        DF_ERRF(e, "data_dir %.200s is not a directory", dir);
        return -1;
    }
    return 0;
}

int df_api_init(struct df_app *a, struct df_err *e)
{
    unsigned n = api_nusers(a);
    const char *dir = FIXED(a->cfg.data_dir);

    if (a->store == NULL || n == 0) {
        DF_ERRF(e, "rule store must be created before the management API");
        return -1;
    }
    if (FIXED(a->cfg.admin_token) == NULL)
        DF_WARN("mgmt: admin_token is empty, the REST API runs WITHOUT authentication (test/debug only)");
    for (unsigned u = 0; u < n; u++)
        if (u >= a->cfg.nusers || FIXED(a->cfg.users[u].token) == NULL)
            DF_WARN("mgmt: user %u has no token, only the admin token can manage it", u);
    if (dir) {
        if (mkdir_p(dir, e) < 0)
            goto fail;
        for (unsigned u = 0; u < n; u++)
            if ((a->jr[u] = df_journal_open(dir, u, e)) == NULL)
                goto fail;
        a->replaying = 1;
        if (replay_all(a, e) < 0)
            goto fail;
        a->replaying = 0;
    } else {
        DF_WARN("mgmt: data_dir is empty, configuration changes are not persisted");
    }
    if (FIXED(a->cfg.mgmt_listen)) {
        a->http = df_http_listen(a->cfg.mgmt_listen, a->cfg.max_body ? a->cfg.max_body : DEF_MAX_BODY, e);
        if (a->http == NULL)
            goto fail;
        DF_INFO("mgmt: REST API listening on %s", a->cfg.mgmt_listen);
    }
    return 0;
fail:
    df_api_close(a);
    return -1;
}
