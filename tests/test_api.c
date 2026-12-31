/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * REST 接口与持久化测试：不经过套接字，直接用 df_api_handle 调各端点。
 * 环境仿照 test_pipe.c：2 个用户、端口 in0/out1/out2、端口组 g、1 个 worker；
 * 持久化目录放在可执行文件旁边（build 目录下），测试结束后删除。
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_rcu_qsbr.h>

#include "common/df_json.h"
#include "ctrl/df_api.h"
#include "ctrl/df_journal.h"
#include "dp/df_worker.h"
#include "pktbuild.h"
#include "rule/df_exact.h"
#include "rule/df_kw.h"
#include "test_env.h"
#include "test_main.h"

/*
 * netflow 段的解析（df_config_parse_netflow）在 df_config.c 里，属于 df_runtime 库；
 * CMake 里 test_api 只链接 df_api，这里直接把它编译进来（REST 接口复用同一套校验）。
 */
#include "ctrl/df_config.c"

int t_fail;
int t_checks;

#define ADM "tok-admin"
#define T0  "tok-alice"
#define T1  "tok-bob"

static struct df_app A;
static struct rte_mempool *MP;
static uint32_t NOW = 100;
static char JDIR[400], JDIR2[400], JDIR3[400];

static unsigned NCAP;
static uint16_t CAP_PORT[64];

static uint16_t tx_capture(void *ctx, uint16_t port, struct rte_mbuf **m, uint16_t n)
{
    (void)ctx;
    for (uint16_t i = 0; i < n; i++) {
        if (NCAP < DF_ARRAY_SIZE(CAP_PORT))
            CAP_PORT[NCAP] = port;
        NCAP++;
        rte_pktmbuf_free(m[i]);
    }
    return n;
}

/* ---------------- 环境 ---------------- */

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/* 搭一套完整环境并 df_api_init（会回放 dir 里的日志）；dir 为空串表示不持久化 */
static int env_up(const char *dir)
{
    struct df_err e = {{0}};
    struct df_store_cfg sc;
    struct df_worker_cfg wc;
    size_t qsz = rte_rcu_qsbr_get_memsize(4);
    struct df_shared *sh = &A.sh;

    memset(&A, 0, sizeof(A));
    A.cfg.nusers = 2;
    strcpy(A.cfg.users[0].name, "alice");
    strcpy(A.cfg.users[0].token, T0);
    strcpy(A.cfg.users[1].name, "bob");
    strcpy(A.cfg.users[1].token, T1);
    strcpy(A.cfg.admin_token, ADM);
    snprintf(A.cfg.data_dir, sizeof(A.cfg.data_dir), "%s", dir);
    A.cfg.max_body = 1 << 20;
    A.cfg.nf.version = 9;                    /* 与 df_config_defaults 一致 */
    A.cfg.nf.tmpl_interval = 60;
    A.cfg.nf_active_timeout = 60;

    sh->nports = 3;
    strcpy(sh->port_name[0], "in0");
    strcpy(sh->port_name[1], "out1");
    strcpy(sh->port_name[2], "out2");
    sh->port_id[0] = 0;
    sh->port_id[1] = 1;
    sh->port_id[2] = 2;
    sh->port_up[0] = sh->port_up[1] = sh->port_up[2] = 1;
    sh->ngroups = 1;
    strcpy(sh->grp[0].name, "g");
    sh->grp[0].n = 2;
    sh->grp[0].member[0] = 1;
    sh->grp[0].member[1] = 2;
    sh->match_inner = 1;
    sh->tcp_timeout = 300;
    sh->tcp_close_timeout = 10;
    sh->udp_timeout = 60;
    sh->dyn_default_timeout = 300;
    sh->info_max_pkts = 4;
    sh->nworkers = 1;
    sh->pcfg.vxlan_port[0] = 4789;
    sh->pcfg.n_vxlan_port = 1;
    sh->qs = rte_zmalloc(NULL, qsz, 64);
    if (sh->qs == NULL)
        return -1;
    rte_rcu_qsbr_init(sh->qs, 4);
    sh->exact = df_exact_create("tapix", 1000, 1000, sh->qs, SOCKET_ID_ANY, &e);
    if (sh->exact == NULL) {
        fprintf(stderr, "exact: %s\n", e.msg);
        return -1;
    }
    memset(&sc, 0, sizeof(sc));
    sc.nusers = 2;
    sc.lim = (struct df_store_limits){1000, 1000, 1000, 100, 100, 100, 100, 50};
    sc.nworkers = 2;                         /* worker 0 + 探测 worker */
    sc.kw_engine = DF_KWE_AUTO;
    sc.socket = SOCKET_ID_ANY;
    A.store = df_store_create(sh, &sc, &e);
    if (A.store == NULL) {
        fprintf(stderr, "store: %s\n", e.msg);
        return -1;
    }
    memset(&wc, 0, sizeof(wc));
    wc.socket = SOCKET_ID_ANY;
    wc.flow_capacity = 4096;
    wc.mp = MP;
    wc.reasm_bufs = 16;
    wc.nf_ring_size = 16384;                 /* 与 dfwd 一致：NetFlow ring 一直创建 */
    wc.tx_fn = tx_capture;
    wc.manual_time = 1;
    A.w[0] = df_worker_create(sh, &wc, &e);
    if (A.w[0] == NULL) {
        fprintf(stderr, "worker: %s\n", e.msg);
        return -1;
    }
    A.nworkers = 1;
    A.worker_lcore[0] = 3;
    A.start_ms = now_ms() - 5000;
    df_worker_set_time(A.w[0], NOW);
    if (df_trace_init(&A, &e) < 0) {
        fprintf(stderr, "trace: %s\n", e.msg);
        return -1;
    }
    if (df_api_init(&A, &e) < 0) {
        fprintf(stderr, "df_api_init: %s\n", e.msg);
        return -1;
    }
    return 0;
}

static void env_down(void)
{
    df_nf_stop(A.nf);
    A.nf = NULL;
    df_api_close(&A);
    df_trace_close(&A);
    df_worker_free(A.w[0]);
    df_store_free(A.store);
    df_exact_free(A.sh.exact);
    rte_free(A.sh.qs);
    memset(&A, 0, sizeof(A));
}

static void rm_dir(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *de;
    char p[600];

    if (d == NULL)
        return;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        snprintf(p, sizeof(p), "%s/%s", dir, de->d_name);
        unlink(p);
    }
    closedir(d);
    rmdir(dir);
}

/* ---------------- 请求 ---------------- */

struct rsp {
    int status;
    char *text;
    struct df_jdoc *doc;
    const struct df_jval *root;
};

static int req(struct rsp *r, const char *method, const char *url, const char *tok, const char *body)
{
    struct df_http_req rq;
    struct df_http_resp rs;
    const char *qm = strchr(url, '?');
    char err[128];

    memset(&rq, 0, sizeof(rq));
    memset(r, 0, sizeof(*r));
    snprintf(rq.method, sizeof(rq.method), "%s", method);
    if (qm) {
        snprintf(rq.path, sizeof(rq.path), "%.*s", (int)(qm - url), url);
        snprintf(rq.query, sizeof(rq.query), "%s", qm + 1);
    } else {
        snprintf(rq.path, sizeof(rq.path), "%s", url);
    }
    if (tok)
        snprintf(rq.auth, sizeof(rq.auth), "Bearer %s", tok);
    if (body) {
        rq.body = strdup(body);
        rq.body_len = strlen(body);
    }
    rs.status = 0;
    df_jw_init(&rs.body);
    df_api_handle(&A, &rq, &rs);
    free(rq.body);
    r->status = rs.status;
    r->text = strdup(rs.body.buf ? rs.body.buf : "");
    t_checks++;
    if (rs.body.oom) {
        t_fail++;
        fprintf(stderr, "  FAIL %s %s: response out of memory\n", method, url);
    }
    df_jw_free(&rs.body);
    r->doc = df_json_parse(r->text, strlen(r->text), err, sizeof(err));
    t_checks++;
    if (r->doc == NULL || df_json_root(r->doc)->type != DF_JOBJ) {
        t_fail++;
        fprintf(stderr, "  FAIL %s %s: response is not a JSON object (%s): %s\n", method, url, err, r->text);
    }
    r->root = r->doc ? df_json_root(r->doc) : NULL;
    return r->status;
}

static void rfree(struct rsp *r)
{
    df_json_free(r->doc);
    free(r->text);
    memset(r, 0, sizeof(*r));
}

/* 发请求并检查状态码，不符合时打印响应 */
#define EXPECT(want, m, url, tok, body) expect_(__LINE__, (want), (m), (url), (tok), (body))
static int expect_(int line, int want, const char *m, const char *url, const char *tok, const char *body)
{
    struct rsp r;
    int st = req(&r, m, url, tok, body);

    t_checks++;
    if (st != want) {
        t_fail++;
        fprintf(stderr, "  FAIL line %d: %s %s -> %d, want %d: %s\n", line, m, url, st, want, r.text);
    }
    rfree(&r);
    return st;
}

/* "a.b.0.c" 形式的路径取值 */
static const struct df_jval *jp(const struct df_jval *v, const char *path)
{
    char buf[128], *save = NULL, *tok;

    snprintf(buf, sizeof(buf), "%s", path);
    for (tok = strtok_r(buf, ".", &save); tok && v; tok = strtok_r(NULL, ".", &save)) {
        if (v->type == DF_JARR) {
            char *end;
            unsigned long i = strtoul(tok, &end, 10);
            v = *end == '\0' && i < v->n ? &v->u.kids[i] : NULL;
        } else {
            v = df_json_get(v, tok);
        }
    }
    return v;
}

static long long jint(const struct df_jval *v, const char *path)
{
    const struct df_jval *x = jp(v, path);
    return x && x->type == DF_JNUM ? (long long)(x->is_int ? x->inum : (int64_t)x->u.num) : -1;
}

static const char *jstr(const struct df_jval *v, const char *path)
{
    const struct df_jval *x = jp(v, path);
    return x && x->type == DF_JSTR ? x->u.str : NULL;
}

static int jbool(const struct df_jval *v, const char *path)
{
    const struct df_jval *x = jp(v, path);
    return x ? x->type == DF_JTRUE : -1;
}

static unsigned jlen(const struct df_jval *v, const char *path)
{
    const struct df_jval *x = jp(v, path);
    return x && (x->type == DF_JARR || x->type == DF_JOBJ) ? x->n : 0;
}

/* ---------------- 报文 ---------------- */

#define IP4(a, b, c, d) (((uint32_t)(a) << 24) | ((b) << 16) | ((c) << 8) | (d))

static void send_pkt(const struct pb *p)
{
    struct rte_mbuf *m = rte_pktmbuf_alloc(MP);
    struct df_mbuf_priv *pv = rte_mbuf_to_priv(m);

    pv->magic = 0;
    memcpy(rte_pktmbuf_append(m, (uint16_t)p->n), p->b, p->n);
    df_worker_set_time(A.w[0], NOW);
    df_worker_process(A.w[0], &m, 1, 0);
}

static void send_tcp(uint32_t sip, uint32_t dip, uint16_t sp, uint16_t dp, const char *payload)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 6, sip, dip);
    pb_tcp(&p, sp, dp, 0x18, 0);
    if (payload)
        pb_payload(&p, payload);
    pb_finish(&p);
    send_pkt(&p);
}

static void send_arp(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x0806);
    pb_zeros(&p, 28);
    pb_finish(&p);
    send_pkt(&p);
}

/* ---------------- 状态快照（用于比较回放前后） ---------------- */

static void jv_canon(struct df_jw *w, const struct df_jval *v)
{
    switch (v->type) {
    case DF_JNULL: df_jw_null(w); break;
    case DF_JFALSE: df_jw_bool(w, 0); break;
    case DF_JTRUE: df_jw_bool(w, 1); break;
    case DF_JNUM: df_jw_int(w, v->is_int ? v->inum : (int64_t)v->u.num); break;
    case DF_JSTR: df_jw_str(w, v->u.str); break;
    case DF_JARR:
        df_jw_arr(w);
        for (uint32_t i = 0; i < v->n; i++)
            jv_canon(w, &v->u.kids[i]);
        df_jw_arr_end(w);
        break;
    default:
        df_jw_obj(w);
        for (uint32_t i = 0; i < v->n; i++) {
            df_jw_key(w, v->u.kids[i].key);
            jv_canon(w, &v->u.kids[i]);
        }
        df_jw_obj_end(w);
        break;
    }
}

static char *jv_dup_canon(const struct df_jval *v)
{
    struct df_jw w;
    char *s;

    df_jw_init(&w);
    if (v)
        jv_canon(&w, v);
    else
        df_jw_null(&w);
    s = strdup(w.buf ? w.buf : "null");
    df_jw_free(&w);
    return s;
}

static int cmp_str(const void *x, const void *y)
{
    return strcmp(*(char *const *)x, *(char *const *)y);
}

/* 各用户的概况、封装模板、全部规则（按内容排序，与内部下标无关） */
static char *dump_state(void)
{
    struct df_jw out;
    char url[128];
    char *res;

    df_jw_init(&out);
    for (unsigned u = 0; u < 2; u++) {
        struct rsp r;
        const struct df_jval *rules;
        char **items;

        snprintf(url, sizeof(url), "/api/v1/users/%u", u);
        req(&r, "GET", url, ADM, NULL);
        df_jw_raw(&out, r.text, strlen(r.text));
        rfree(&r);
        snprintf(url, sizeof(url), "/api/v1/users/%u/encaps", u);
        req(&r, "GET", url, ADM, NULL);
        df_jw_raw(&out, r.text, strlen(r.text));
        rfree(&r);
        snprintf(url, sizeof(url), "/api/v1/users/%u/rules?limit=10000", u);
        req(&r, "GET", url, ADM, NULL);
        rules = jp(r.root, "rules");
        if (rules == NULL || rules->type != DF_JARR) {
            rfree(&r);
            continue;
        }
        items = calloc(rules->n + 1, sizeof(char *));
        for (uint32_t i = 0; i < rules->n; i++) {
            struct df_jw w;
            df_jw_init(&w);
            jv_canon(&w, &rules->u.kids[i]);
            items[i] = strdup(w.buf);
            df_jw_free(&w);
        }
        qsort(items, rules->n, sizeof(char *), cmp_str);
        for (uint32_t i = 0; i < rules->n; i++) {
            df_jw_raw(&out, items[i], strlen(items[i]));
            free(items[i]);
        }
        free(items);
        rfree(&r);
    }
    res = strdup(out.buf ? out.buf : "");
    df_jw_free(&out);
    return res;
}

static int same_state(const char *before, const char *after)
{
    if (strcmp(before, after) == 0)
        return 1;
    fprintf(stderr, "  state differs:\n    before: %.2000s\n    after:  %.2000s\n", before, after);
    return 0;
}

/* ---------------- 用例：鉴权与错误路径 ---------------- */

static void test_auth(void)
{
    struct rsp r;

    EXPECT(401, "GET", "/api/v1/status", NULL, NULL);
    EXPECT(401, "GET", "/api/v1/status", "nope", NULL);
    EXPECT(401, "GET", "/api/v1/users/0", "", NULL);
    CHECK_EQ(req(&r, "GET", "/api/v1/users/0/rules", "tok-alicex", NULL), 401);
    CHECK(jstr(r.root, "error") != NULL);
    rfree(&r);
    EXPECT(200, "GET", "/api/v1/status", ADM, NULL);
    EXPECT(200, "GET", "/api/v1/status", T0, NULL);
    EXPECT(200, "GET", "/api/v1/users/0", T0, NULL);
    EXPECT(200, "GET", "/api/v1/users/alice", T0, NULL);
    EXPECT(200, "GET", "/api/v1/users/bob/rules", T1, NULL);
    /* 用户 token 访问别的用户、系统端点 */
    EXPECT(403, "GET", "/api/v1/users/1", T0, NULL);
    EXPECT(403, "GET", "/api/v1/users/bob/rules", T0, NULL);
    EXPECT(403, "POST", "/api/v1/users/0/rules", T1, "{\"id\":1,\"type\":\"mask\",\"action\":{\"port\":\"out1\"}}");
    EXPECT(403, "GET", "/api/v1/users/nobody", T0, NULL);
    EXPECT(403, "GET", "/api/v1/users", T0, NULL);
    EXPECT(403, "GET", "/api/v1/workers", T1, NULL);
    EXPECT(403, "POST", "/api/v1/snapshot", T0, NULL);
    /* 管理员全通 */
    EXPECT(200, "GET", "/api/v1/users", ADM, NULL);
    EXPECT(200, "GET", "/api/v1/workers", ADM, NULL);
    EXPECT(200, "GET", "/api/v1/users/1", ADM, NULL);
    EXPECT(200, "GET", "/api/v1/users/bob/encaps", ADM, NULL);
    EXPECT(404, "GET", "/api/v1/users/nobody", ADM, NULL);
    EXPECT(404, "GET", "/api/v1/users/7", ADM, NULL);
    /* 头部格式 */
    {
        struct df_http_req rq;
        struct df_http_resp rs;

        memset(&rq, 0, sizeof(rq));
        strcpy(rq.method, "GET");
        strcpy(rq.path, "/api/v1/workers");
        strcpy(rq.auth, "  bearer \t" ADM "  ");
        df_jw_init(&rs.body);
        df_api_handle(&A, &rq, &rs);
        CHECK_EQ(rs.status, 200);
        df_jw_free(&rs.body);
        strcpy(rq.auth, "Basic " ADM);
        df_jw_init(&rs.body);
        df_api_handle(&A, &rq, &rs);
        CHECK_EQ(rs.status, 401);
        df_jw_free(&rs.body);
        strcpy(rq.auth, "Bearer");
        df_jw_init(&rs.body);
        df_api_handle(&A, &rq, &rs);
        CHECK_EQ(rs.status, 401);
        df_jw_free(&rs.body);
    }
}

static void test_errors(void)
{
    struct rsp r;

    EXPECT(404, "GET", "/", ADM, NULL);
    EXPECT(404, "GET", "/api/v1", ADM, NULL);
    EXPECT(404, "GET", "/api/v2/status", ADM, NULL);
    EXPECT(404, "GET", "/api/v1/nope", ADM, NULL);
    EXPECT(404, "GET", "/api/v1/status/x", ADM, NULL);
    EXPECT(404, "GET", "/api/v1/users/0/nope", ADM, NULL);
    EXPECT(404, "GET", "/api/v1/users/0/rules/1/nope", ADM, NULL);
    EXPECT(404, "GET", "/api/v1/a/b/c/d/e/f/g/h/i/j", ADM, NULL);
    EXPECT(405, "DELETE", "/api/v1/status", ADM, NULL);
    EXPECT(405, "GET", "/api/v1/snapshot", ADM, NULL);
    EXPECT(400, "PUT", "/api/v1/users/0/rules", ADM, "{}");         /* 批量修改：不是合法规则 */
    EXPECT(405, "POST", "/api/v1/users/0/rules/1", ADM, "{}");
    EXPECT(405, "GET", "/api/v1/users/0/commit", ADM, NULL);
    EXPECT(405, "GET", "/api/v1/users/0/rules/delete", ADM, NULL);
    EXPECT(405, "POST", "/api/v1/users/0/config", ADM, "{}");
    EXPECT(405, "PATCH", "/api/v1/users/0", ADM, NULL);
    CHECK_EQ(req(&r, "POST", "/api/v1/users/0/rules", ADM, "{\"id\":1,"), 400);
    CHECK(jstr(r.root, "error") && strstr(jstr(r.root, "error"), "invalid JSON") != NULL);
    rfree(&r);
    EXPECT(400, "POST", "/api/v1/users/0/rules", ADM, "");
    EXPECT(400, "POST", "/api/v1/users/0/rules", ADM, "123");
    EXPECT(400, "POST", "/api/v1/users/0/rules", ADM, "[]");
    EXPECT(400, "PUT", "/api/v1/users/0/config", ADM, "[1]");
    EXPECT(400, "GET", "/api/v1/users/0/rules/abc", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/users/0/rules/0", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/users/0/rules?limit=abc", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/users/0/rules?offset=-1", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/users/0/rules?type=bogus", ADM, NULL);
    EXPECT(400, "POST", "/api/v1/users/0/rules?commit=maybe", ADM, "{\"id\":1}");
    EXPECT(400, "PUT", "/api/v1/users/0/rules/5/prio", ADM, "{\"prio\":-1}");
    /* 路径编码 */
    EXPECT(200, "GET", "/api/v1/users/%61lice", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/users/%zz", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/users/%00", ADM, NULL);
    EXPECT(200, "GET", "//api//v1//status/", ADM, NULL);
    CHECK_EQ(df_api_poll(&A, 1), 0);           /* 没有监听时只是等待 */
}

/* ---------------- 用例：规则增删查 ---------------- */

#define R_EXACT1 "{\"id\":1,\"type\":\"exact\",\"prio\":100,\"sip\":\"10.0.0.1\",\"dip\":\"10.0.0.2\",\"sport\":1000," \
                 "\"dport\":80,\"proto\":\"tcp\",\"action\":{\"port\":\"out1\"}}"
#define R_MASK2  "{\"id\":2,\"type\":\"mask\",\"prio\":50,\"dport\":80,\"action\":{\"port\":\"out2\"}}"
#define R_KW3    "{\"id\":3,\"type\":\"keyword\",\"prio\":10,\"pattern\":\"str:HELLO\",\"action\":{\"group\":\"g\"}}"

static void test_batch_add(void)
{
    struct rsp r;
    const char *err;

    CHECK_EQ(req(&r, "POST", "/api/v1/users/0/rules", T0, "[" R_EXACT1 "," R_MASK2 "," R_KW3 "]"), 200);
    CHECK_EQ(jint(r.root, "added"), 3);
    CHECK_EQ(jbool(r.root, "committed"), 0);
    CHECK_EQ(jint(r.root, "pending"), 2);            /* 精确规则立即生效，其余暂存 */
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/1", T0, NULL);
    CHECK_STR(jstr(r.root, "state"), "live");
    CHECK_STR(jstr(r.root, "sip"), "10.0.0.1");
    CHECK_EQ(jint(r.root, "proto"), 6);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/2", T0, NULL);
    CHECK_STR(jstr(r.root, "state"), "pending_add");
    rfree(&r);

    /* 中间一条解析失败：整批拒绝，指出第几条和规则号 */
    CHECK_EQ(req(&r, "POST", "/api/v1/users/0/rules", T0,
                 "[{\"id\":4,\"type\":\"mask\",\"dport\":81,\"action\":{\"port\":\"out1\"}},"
                 "{\"id\":5,\"type\":\"mask\",\"sip\":\"300.1.1.1\",\"action\":{\"port\":\"out1\"}},"
                 "{\"id\":6,\"type\":\"mask\",\"dport\":82,\"action\":{\"port\":\"out1\"}}]"), 400);
    err = jstr(r.root, "error");
    CHECK(err && strstr(err, "rule #2") && strstr(err, "rule 5"));
    rfree(&r);
    EXPECT(404, "GET", "/api/v1/users/0/rules/4", T0, NULL);

    /* 第三条与已有规则冲突：前两条（含立即生效的精确规则）要撤销 */
    CHECK_EQ(req(&r, "POST", "/api/v1/users/0/rules", T0,
                 "[{\"id\":7,\"type\":\"exact\",\"sip\":\"10.0.0.7\",\"dip\":\"10.0.0.8\",\"sport\":1,\"dport\":2,"
                 "\"proto\":6,\"action\":{\"port\":\"out1\"}},"
                 "{\"id\":8,\"type\":\"mask\",\"dport\":82,\"action\":{\"port\":\"out1\"}},"
                 "{\"id\":2,\"type\":\"mask\",\"dport\":83,\"action\":{\"port\":\"out1\"}}]"), 409);
    err = jstr(r.root, "error");
    CHECK(err && strstr(err, "rule #3") && strstr(err, "already exists"));
    rfree(&r);
    EXPECT(404, "GET", "/api/v1/users/0/rules/7", T0, NULL);
    EXPECT(404, "GET", "/api/v1/users/0/rules/8", T0, NULL);
    EXPECT(200, "POST", "/api/v1/users/0/rules", T0,
           "{\"id\":7,\"type\":\"exact\",\"sip\":\"10.0.0.7\",\"dip\":\"10.0.0.8\",\"sport\":1,\"dport\":2,"
           "\"proto\":6,\"action\":{\"port\":\"out1\"}}");

    /* {"rules":[...]} 形式 */
    CHECK_EQ(req(&r, "POST", "/api/v1/users/0/rules", T0,
                 "{\"rules\":[{\"id\":9,\"type\":\"host\",\"pattern\":\"*.example.com\",\"action\":{\"port\":\"out1\"}},"
                 "{\"id\":10,\"type\":\"url\",\"match\":\"prefix\",\"pattern\":\"www.example.com/a/\","
                 "\"action\":{\"port\":\"out2\",\"truncate\":128}}]}"), 200);
    CHECK_EQ(jint(r.root, "added"), 2);
    rfree(&r);

    /* 单条 + ?commit=1：之前暂存的也一起发布 */
    CHECK_EQ(req(&r, "POST", "/api/v1/users/0/rules?commit=1", T0,
                 "{\"id\":11,\"type\":\"sni\",\"pattern\":\"pq.example.net\",\"action\":{\"port\":\"out1\"}}"), 200);
    CHECK_EQ(jbool(r.root, "committed"), 1);
    CHECK(jp(r.root, "build_ms") != NULL);
    CHECK_EQ(jint(r.root, "pending"), 0);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/2", T0, NULL);
    CHECK_STR(jstr(r.root, "state"), "live");
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/11", T0, NULL);
    CHECK_STR(jstr(r.root, "state"), "live");
    CHECK_STR(jstr(r.root, "type"), "sni");
    rfree(&r);

    /* 规则库层面的错误原样带出 */
    CHECK_EQ(req(&r, "POST", "/api/v1/users/0/rules", T0,
                 "{\"id\":12,\"type\":\"exact\",\"sip\":\"10.0.0.2\",\"dip\":\"10.0.0.1\",\"sport\":80,\"dport\":1000,"
                 "\"proto\":6,\"bidir\":true,\"action\":{\"port\":\"out1\"}}"), 409);
    CHECK(jstr(r.root, "error") && strstr(jstr(r.root, "error"), "five-tuple already used by rule 1"));
    rfree(&r);
    CHECK_EQ(req(&r, "POST", "/api/v1/users/0/rules", T0,
                 "{\"id\":13,\"type\":\"mask\",\"dport\":84,\"action\":{\"port\":\"nope\"}}"), 400);
    CHECK(jstr(r.root, "error") && strstr(jstr(r.root, "error"), "unknown port 'nope'"));
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules", T0, NULL);
    CHECK_EQ(jint(r.root, "total"), 7);            /* 1 2 3 7 9 10 11 */
    CHECK_EQ(jlen(r.root, "rules"), 7);
    rfree(&r);
}

static void add_mask_range(unsigned u, uint32_t first, unsigned n, int commit)
{
    struct df_jw w;
    char url[96];

    df_jw_init(&w);
    df_jw_arr(&w);
    for (unsigned i = 0; i < n; i++) {
        df_jw_obj(&w);
        df_jw_kuint(&w, "id", first + i);
        df_jw_kstr(&w, "type", "mask");
        df_jw_kuint(&w, "prio", 1000 + i);
        df_jw_kuint(&w, "dport", 10000 + first + i);
        df_jw_kstr(&w, "proto", "udp");
        df_jw_key(&w, "action");
        df_jw_obj(&w);
        df_jw_kstr(&w, "port", "out1");
        df_jw_obj_end(&w);
        df_jw_obj_end(&w);
    }
    df_jw_arr_end(&w);
    snprintf(url, sizeof(url), "/api/v1/users/%u/rules%s", u, commit ? "?commit=1" : "");
    EXPECT(200, "POST", url, ADM, w.buf);
    df_jw_free(&w);
}

static void test_query_list(void)
{
    struct rsp r;
    uint8_t seen[25];
    unsigned got = 0;

    add_mask_range(1, 100, 25, 1);
    memset(seen, 0, sizeof(seen));
    for (unsigned page = 0; page < 3; page++) {
        char url[128];
        const struct df_jval *rules;

        snprintf(url, sizeof(url), "/api/v1/users/bob/rules?type=mask&offset=%u&limit=10", page * 10);
        CHECK_EQ(req(&r, "GET", url, T1, NULL), 200);
        CHECK_EQ(jint(r.root, "total"), 25);
        rules = jp(r.root, "rules");
        CHECK(rules && rules->n == (page < 2 ? 10u : 5u));
        for (uint32_t i = 0; rules && i < rules->n; i++) {
            long long id = jint(&rules->u.kids[i], "id");
            CHECK(id >= 100 && id < 125);
            if (id >= 100 && id < 125 && !seen[id - 100]) {
                seen[id - 100] = 1;
                got++;
            }
            CHECK_STR(jstr(&rules->u.kids[i], "state"), "live");
        }
        rfree(&r);
    }
    CHECK_EQ(got, 25);                                /* 三页不重不漏 */
    req(&r, "GET", "/api/v1/users/1/rules?offset=30", T1, NULL);
    CHECK_EQ(jlen(r.root, "rules"), 0);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/1/rules?limit=100000", T1, NULL);
    CHECK_EQ(jint(r.root, "limit"), 10000);
    CHECK_EQ(jlen(r.root, "rules"), 25);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/1/rules?type=exact", T1, NULL);
    CHECK_EQ(jint(r.root, "total"), 0);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules?type=keyword&limit=0", T0, NULL);
    CHECK_EQ(jint(r.root, "total"), 1);
    CHECK_EQ(jlen(r.root, "rules"), 0);
    rfree(&r);
    /* 单条：规范化后的字段 + state + stats */
    CHECK_EQ(req(&r, "GET", "/api/v1/users/1/rules/103", T1, NULL), 200);
    CHECK_EQ(jint(r.root, "id"), 103);
    CHECK_STR(jstr(r.root, "type"), "mask");
    CHECK_EQ(jint(r.root, "prio"), 1003);
    CHECK_EQ(jint(r.root, "proto"), 17);
    CHECK_EQ(jint(r.root, "dport"), 10103);
    CHECK_STR(jstr(r.root, "action.port"), "out1");
    CHECK_STR(jstr(r.root, "state"), "live");
    CHECK_EQ(jint(r.root, "stats.pkts"), 0);
    CHECK_EQ(jint(r.root, "stats.last_hit"), 0);
    rfree(&r);
    EXPECT(404, "GET", "/api/v1/users/1/rules/99", T1, NULL);
}

static void test_delete(void)
{
    struct rsp r;

    EXPECT(200, "DELETE", "/api/v1/users/1/rules/100", T1, NULL);
    req(&r, "GET", "/api/v1/users/1/rules/100", T1, NULL);
    CHECK_STR(jstr(r.root, "state"), "pending_delete");
    rfree(&r);
    EXPECT(404, "DELETE", "/api/v1/users/1/rules/100", T1, NULL);
    EXPECT(200, "POST", "/api/v1/users/1/commit", T1, NULL);
    EXPECT(404, "GET", "/api/v1/users/1/rules/100", T1, NULL);
    CHECK_EQ(req(&r, "DELETE", "/api/v1/users/1/rules/101?commit=1", T1, NULL), 200);
    CHECK_EQ(jint(r.root, "deleted"), 1);
    CHECK_EQ(jbool(r.root, "committed"), 1);
    rfree(&r);
    EXPECT(404, "GET", "/api/v1/users/1/rules/101", T1, NULL);
    /* 精确规则立即删除 */
    EXPECT(200, "DELETE", "/api/v1/users/0/rules/7", T0, NULL);
    EXPECT(404, "GET", "/api/v1/users/0/rules/7", T0, NULL);
    /* 批量删除：整批检查 */
    CHECK_EQ(req(&r, "POST", "/api/v1/users/1/rules/delete", T1, "{\"ids\":[102,103]}"), 200);
    CHECK_EQ(jint(r.root, "deleted"), 2);
    rfree(&r);
    CHECK_EQ(req(&r, "POST", "/api/v1/users/1/rules/delete", T1, "{\"ids\":[104,99999]}"), 404);
    CHECK(jstr(r.root, "error") && strstr(jstr(r.root, "error"), "99999"));
    rfree(&r);
    req(&r, "GET", "/api/v1/users/1/rules/104", T1, NULL);
    CHECK_STR(jstr(r.root, "state"), "live");
    rfree(&r);
    EXPECT(400, "POST", "/api/v1/users/1/rules/delete", T1, "{\"ids\":[104,104]}");
    EXPECT(400, "POST", "/api/v1/users/1/rules/delete", T1, "{\"ids\":[]}");
    EXPECT(400, "POST", "/api/v1/users/1/rules/delete", T1, "{\"ids\":\"104\"}");
    EXPECT(400, "POST", "/api/v1/users/1/rules/delete", T1, "{\"ids\":[0]}");
    EXPECT(200, "POST", "/api/v1/users/1/rules/delete?commit=1", T1, "{\"ids\":[104,\"105\"]}");
    EXPECT(404, "GET", "/api/v1/users/1/rules/104", T1, NULL);
    EXPECT(404, "GET", "/api/v1/users/1/rules/105", T1, NULL);
    req(&r, "GET", "/api/v1/users/1/rules", T1, NULL);
    CHECK_EQ(jint(r.root, "total"), 19);
    rfree(&r);
}

static void test_prio(void)
{
    struct rsp r;

    CHECK_EQ(req(&r, "PUT", "/api/v1/users/1/rules/106/prio", T1, "{\"prio\":7}"), 200);
    CHECK_EQ(jint(r.root, "updated"), 1);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/1/rules/106", T1, NULL);
    CHECK_EQ(jint(r.root, "prio"), 7);
    rfree(&r);
    EXPECT(404, "PUT", "/api/v1/users/1/rules/999999/prio", T1, "{\"prio\":1}");
    EXPECT(400, "PUT", "/api/v1/users/1/rules/106/prio", T1, "{\"prio\":\"x\"}");
    EXPECT(400, "PUT", "/api/v1/users/1/rules/106/prio", T1, "{\"prio\":536870911}");
    EXPECT(400, "PUT", "/api/v1/users/1/rules/106/prio", T1, "{}");
    EXPECT(405, "POST", "/api/v1/users/1/rules/106/prio", T1, "{\"prio\":1}");
    CHECK_EQ(req(&r, "POST", "/api/v1/users/1/prio", T1,
                 "{\"items\":[{\"id\":106,\"prio\":1},{\"id\":107,\"prio\":2}]}"), 200);
    CHECK_EQ(jint(r.root, "updated"), 2);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/1/rules/107", T1, NULL);
    CHECK_EQ(jint(r.root, "prio"), 2);
    rfree(&r);
    /* 有一条不存在：整批不生效 */
    EXPECT(404, "POST", "/api/v1/users/1/prio", T1, "{\"items\":[{\"id\":106,\"prio\":9},{\"id\":4242,\"prio\":2}]}");
    req(&r, "GET", "/api/v1/users/1/rules/106", T1, NULL);
    CHECK_EQ(jint(r.root, "prio"), 1);
    rfree(&r);
    EXPECT(400, "POST", "/api/v1/users/1/prio", T1, "{\"items\":[]}");
    EXPECT(400, "POST", "/api/v1/users/1/prio", T1, "{\"items\":[{\"id\":106}]}");
}

static void test_commit_rollback(void)
{
    struct rsp r;
    long long commits;

    req(&r, "GET", "/api/v1/status", ADM, NULL);
    commits = jint(r.root, "store.commits");
    rfree(&r);
    EXPECT(200, "POST", "/api/v1/users/0/rules", T0, "{\"id\":200,\"type\":\"mask\",\"dport\":2000,\"action\":{\"port\":\"out1\"}}");
    req(&r, "GET", "/api/v1/users/0", T0, NULL);
    CHECK_EQ(jint(r.root, "pending"), 1);
    rfree(&r);
    CHECK_EQ(req(&r, "POST", "/api/v1/users/0/rollback", T0, NULL), 200);
    CHECK_EQ(jint(r.root, "discarded"), 1);
    rfree(&r);
    EXPECT(404, "GET", "/api/v1/users/0/rules/200", T0, NULL);

    EXPECT(200, "POST", "/api/v1/users/0/rules", T0, "{\"id\":201,\"type\":\"mask\",\"dport\":2001,\"action\":{\"port\":\"out1\"}}");
    CHECK_EQ(req(&r, "POST", "/api/v1/users/0/commit", T0, NULL), 200);
    CHECK_EQ(jbool(r.root, "ok"), 1);
    CHECK(jp(r.root, "build_ms") != NULL);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/201", T0, NULL);
    CHECK_STR(jstr(r.root, "state"), "live");
    rfree(&r);

    /* 编译失败：返回出错规则号，暂存的修改留着等回滚 */
    EXPECT(200, "POST", "/api/v1/users/0/rules", T0,
           "{\"id\":60,\"type\":\"keyword\",\"pattern\":\"hex:41\",\"mask\":\"hex:00\",\"action\":{\"port\":\"out1\"}}");
    CHECK_EQ(req(&r, "POST", "/api/v1/users/0/commit", T0, NULL), 400);
    CHECK(jstr(r.root, "error") && strstr(jstr(r.root, "error"), "rule 60"));
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/60", T0, NULL);
    CHECK_STR(jstr(r.root, "state"), "pending_add");
    rfree(&r);
    EXPECT(200, "POST", "/api/v1/users/0/rollback", T0, NULL);
    EXPECT(404, "GET", "/api/v1/users/0/rules/60", T0, NULL);
    /* ?commit=1 提交失败：本次添加的规则一并撤销 */
    CHECK_EQ(req(&r, "POST", "/api/v1/users/0/rules?commit=1", T0,
                 "[{\"id\":61,\"type\":\"keyword\",\"pattern\":\"hex:42\",\"mask\":\"hex:00\",\"action\":{\"port\":\"out1\"}},"
                 "{\"id\":62,\"type\":\"exact\",\"sip\":\"10.9.9.1\",\"dip\":\"10.9.9.2\",\"sport\":5,\"dport\":6,"
                 "\"proto\":17,\"action\":{\"port\":\"out1\"}}]"), 400);
    CHECK(jstr(r.root, "error") && strstr(jstr(r.root, "error"), "rule 61"));
    rfree(&r);
    EXPECT(404, "GET", "/api/v1/users/0/rules/61", T0, NULL);
    EXPECT(404, "GET", "/api/v1/users/0/rules/62", T0, NULL);
    req(&r, "GET", "/api/v1/users/0", T0, NULL);
    CHECK_EQ(jint(r.root, "pending"), 0);
    rfree(&r);
    req(&r, "GET", "/api/v1/status", ADM, NULL);
    CHECK(jint(r.root, "store.commits") > commits);
    rfree(&r);
}

#define ENCAP_E1 "{\"name\":\"e1\",\"hex\":\"ffffffffffff0000000000010800" \
                 "4500000000000000401100000101010102020202100012b500000000\"," \
                 "\"fields\":[{\"field\":\"len_from\",\"off\":16,\"arg\":14},{\"field\":\"ipv4_csum\",\"off\":14}," \
                 "{\"field\":\"len_from\",\"off\":38,\"arg\":34},{\"field\":\"rule_id\",\"off\":0,\"width\":4}]}"

static void test_encap_config(void)
{
    struct rsp r;

    CHECK_EQ(req(&r, "POST", "/api/v1/users/1/encaps", T1, ENCAP_E1), 200);
    CHECK_EQ(jint(r.root, "id"), 1);
    CHECK_STR(jstr(r.root, "name"), "e1");
    rfree(&r);
    CHECK_EQ(req(&r, "POST", "/api/v1/users/1/encaps", T1, ENCAP_E1), 409);
    CHECK(jstr(r.root, "error") && strstr(jstr(r.root, "error"), "already exists"));
    rfree(&r);
    EXPECT(400, "POST", "/api/v1/users/1/encaps", T1, "{\"name\":\"e2\",\"hex\":\"zz\"}");
    EXPECT(400, "POST", "/api/v1/users/1/encaps", T1, "{\"hex\":\"00\"}");
    EXPECT(400, "POST", "/api/v1/users/1/encaps", T1, "{\"name\":\"0123456789012345678901234567890123\",\"hex\":\"00\"}");
    EXPECT(400, "POST", "/api/v1/users/1/encaps", T1, "{\"name\":\"e3\",\"hex\":\"0000\",\"fields\":[{\"field\":\"dev\",\"off\":5}]}");
    /* 换行出现在请求体里也没关系 */
    EXPECT(200, "POST", "/api/v1/users/1/encaps", T1, "{\n\"name\": \"e4\",\r\n \"hex\": \"00112233\"\n}\n");
    CHECK_EQ(req(&r, "GET", "/api/v1/users/1/encaps", T1, NULL), 200);
    CHECK_EQ(jlen(r.root, "encaps"), 2);
    CHECK_STR(jstr(r.root, "encaps.0.name"), "e1");
    CHECK_EQ(jint(r.root, "encaps.0.len"), 42);
    CHECK_EQ(jlen(r.root, "encaps.0.fields"), 4);
    CHECK_STR(jstr(r.root, "encaps.0.fields.1.field"), "ipv4_csum");
    CHECK_STR(jstr(r.root, "encaps.1.hex"), "00112233");
    rfree(&r);
    EXPECT(200, "POST", "/api/v1/users/1/rules?commit=1", T1,
           "{\"id\":50,\"type\":\"mask\",\"prio\":10,\"dport\":4444,\"action\":{\"port\":\"out1\",\"encap\":\"e1\"}}");
    req(&r, "GET", "/api/v1/users/1/rules/50", T1, NULL);
    CHECK_STR(jstr(r.root, "action.encap"), "e1");
    rfree(&r);
    EXPECT(400, "POST", "/api/v1/users/0/rules", T0,
           "{\"id\":51,\"type\":\"mask\",\"dport\":4444,\"action\":{\"port\":\"out1\",\"encap\":\"e1\"}}");

    /* 用户配置：默认动作、禁用 */
    NCAP = 0;
    send_arp();
    CHECK_EQ(NCAP, 0);
    CHECK_EQ(req(&r, "PUT", "/api/v1/users/1/config", T1, "{\"default_action\":{\"port\":\"out2\"}}"), 200);
    CHECK_STR(jstr(r.root, "config.default_action.port"), "out2");
    CHECK_EQ(jbool(r.root, "config.enabled"), 1);
    rfree(&r);
    NCAP = 0;
    send_arp();
    CHECK(NCAP == 1 && CAP_PORT[0] == 2);
    EXPECT(200, "PUT", "/api/v1/users/1/config", T1, "{\"enabled\":false}");
    req(&r, "GET", "/api/v1/users/1", T1, NULL);
    CHECK_EQ(jbool(r.root, "enabled"), 0);
    CHECK_STR(jstr(r.root, "default_action.port"), "out2");
    CHECK_STR(jstr(r.root, "encaps.0.name"), "e1");
    rfree(&r);
    NCAP = 0;
    send_arp();
    CHECK_EQ(NCAP, 0);
    EXPECT(200, "PUT", "/api/v1/users/1/config", T1, "{\"enabled\":true,\"default_action\":{\"group\":\"g\",\"truncate\":64}}");
    req(&r, "GET", "/api/v1/users/bob", T1, NULL);
    CHECK_EQ(jbool(r.root, "enabled"), 1);
    CHECK_STR(jstr(r.root, "default_action.group"), "g");
    CHECK_EQ(jint(r.root, "default_action.truncate"), 64);
    rfree(&r);
    EXPECT(400, "PUT", "/api/v1/users/1/config", T1, "{\"default_action\":{\"port\":\"nope\"}}");
    EXPECT(400, "PUT", "/api/v1/users/1/config", T1, "{\"bogus\":1}");
    EXPECT(400, "PUT", "/api/v1/users/1/config", T1, "{\"enabled\":\"yes\"}");
    req(&r, "GET", "/api/v1/users/0", T0, NULL);
    CHECK_STR(jstr(r.root, "default_action.verdict"), "drop");
    CHECK_EQ(jlen(r.root, "encaps"), 0);
    rfree(&r);
}

/* ---------------- 用例：统计、动态规则、系统状态 ---------------- */

static void test_stats(void)
{
    struct rsp r;
    int found = 0;

    EXPECT(200, "POST", "/api/v1/users/0/rules?commit=1", T0,
           "{\"id\":300,\"type\":\"mask\",\"prio\":5,\"dport\":5555,\"action\":{\"port\":\"out1\"}}");
    for (int i = 0; i < 3; i++)
        send_tcp(IP4(10, 30, 0, 1), IP4(10, 30, 0, 2), (uint16_t)(3000 + i), 5555, "abc");
    df_worker_stats_flush(A.w[0]);
    CHECK_EQ(req(&r, "GET", "/api/v1/users/0/rules/300", T0, NULL), 200);
    CHECK_EQ(jint(r.root, "stats.pkts"), 3);
    CHECK(jint(r.root, "stats.bytes") > 3 * 54);
    CHECK(jint(r.root, "stats.last_hit") > 1600000000);
    rfree(&r);
    CHECK_EQ(req(&r, "GET", "/api/v1/users/0/stats?ids=300,999,2", T0, NULL), 200);
    CHECK_EQ(jlen(r.root, "stats"), 2);
    CHECK_EQ(jint(r.root, "stats.0.id"), 300);
    CHECK_EQ(jint(r.root, "stats.0.pkts"), 3);
    CHECK_STR(jstr(r.root, "stats.0.type"), "mask");
    CHECK_EQ(jint(r.root, "stats.1.id"), 2);
    CHECK_EQ(jlen(r.root, "missing"), 1);
    CHECK_EQ(jint(r.root, "missing.0"), 999);
    rfree(&r);
    CHECK_EQ(req(&r, "GET", "/api/v1/users/0/stats?top=5", T0, NULL), 200);
    for (unsigned i = 0; i < jlen(r.root, "stats"); i++) {
        char p[32];
        snprintf(p, sizeof(p), "stats.%u.id", i);
        if (jint(r.root, p) == 300)
            found = 1;
        snprintf(p, sizeof(p), "stats.%u.pkts", i);
        CHECK(jint(r.root, p) > 0);
    }
    CHECK(found);
    CHECK(jint(r.root, "total_pkts") >= 3);
    CHECK_EQ(jint(r.root, "rules"), 8);
    rfree(&r);
    EXPECT(400, "GET", "/api/v1/users/0/stats?ids=abc", T0, NULL);
    EXPECT(400, "GET", "/api/v1/users/0/stats?ids=1&top=2", T0, NULL);
    EXPECT(400, "GET", "/api/v1/users/0/stats?top=x", T0, NULL);
    /* 清零 */
    CHECK_EQ(req(&r, "POST", "/api/v1/users/0/stats/clear", T0, "{\"ids\":[300,999]}"), 200);
    CHECK_EQ(jint(r.root, "cleared"), 1);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/300", T0, NULL);
    CHECK_EQ(jint(r.root, "stats.pkts"), 0);
    CHECK_EQ(jint(r.root, "stats.last_hit"), 0);
    rfree(&r);
    send_tcp(IP4(10, 30, 0, 1), IP4(10, 30, 0, 2), 3100, 5555, "abc");
    df_worker_stats_flush(A.w[0]);
    req(&r, "GET", "/api/v1/users/0/rules/300", T0, NULL);
    CHECK_EQ(jint(r.root, "stats.pkts"), 1);
    rfree(&r);
    EXPECT(200, "POST", "/api/v1/users/0/stats/clear", T0, NULL);
    req(&r, "GET", "/api/v1/users/0/rules/300", T0, NULL);
    CHECK_EQ(jint(r.root, "stats.pkts"), 0);
    rfree(&r);
    EXPECT(400, "POST", "/api/v1/users/0/stats/clear", T0, "{\"ids\":[\"x\"]}");
}

static long long dyn_total(const char *url, const char *tok)
{
    struct rsp r;
    long long n;

    req(&r, "GET", url, tok, NULL);
    n = jint(r.root, "total");
    rfree(&r);
    return n;
}

static void test_dynamic(void)
{
    struct rsp r;
    const struct df_jval *d;
    int ok = 0;

    EXPECT(200, "POST", "/api/v1/users/0/rules?commit=1", T0,
           "{\"id\":400,\"type\":\"keyword\",\"prio\":3,\"pattern\":\"str:SECRET\","
           "\"action\":{\"port\":\"out1\",\"bind_dynamic\":true,\"dynamic_timeout\":30}}");
    /* 发起方 IP 大于响应方：规范化 key 交换了方向，输出要还原成发起方向 */
    send_tcp(IP4(10, 40, 0, 9), IP4(10, 40, 0, 2), 2000, 8080, "hello");
    CHECK_EQ(dyn_total("/api/v1/users/0/dynamic", T0), 0);
    send_tcp(IP4(10, 40, 0, 9), IP4(10, 40, 0, 2), 2000, 8080, "xxSECRETyy");
    send_tcp(IP4(10, 40, 0, 2), IP4(10, 40, 0, 9), 8080, 2000, "resp");
    CHECK_EQ(req(&r, "GET", "/api/v1/users/0/dynamic", T0, NULL), 200);
    CHECK_EQ(jint(r.root, "total"), 1);
    CHECK_EQ(jbool(r.root, "truncated"), 0);
    d = jp(r.root, "dynamic.0");
    CHECK(d != NULL);
    CHECK_EQ(jint(d, "rule"), 400);
    CHECK_EQ(jint(d, "worker"), 0);
    CHECK_EQ(jint(d, "family"), 4);
    CHECK_EQ(jint(d, "proto"), 6);
    CHECK_STR(jstr(d, "sip"), "10.40.0.9");
    CHECK_EQ(jint(d, "sport"), 2000);
    CHECK_STR(jstr(d, "dip"), "10.40.0.2");
    CHECK_EQ(jint(d, "dport"), 8080);
    CHECK_EQ(jint(d, "remaining_s"), 30);
    CHECK_EQ(jint(d, "pkts"), 3);
    CHECK(jint(d, "bytes") > 0);
    rfree(&r);
    /* 第二条流，方向不交换 */
    send_tcp(IP4(10, 40, 0, 1), IP4(10, 40, 0, 3), 2001, 8081, "SECRET!");
    CHECK_EQ(req(&r, "GET", "/api/v1/users/0/dynamic", T0, NULL), 200);
    CHECK_EQ(jint(r.root, "total"), 2);
    for (unsigned i = 0; i < 2; i++) {
        char p[32];
        snprintf(p, sizeof(p), "dynamic.%u", i);
        d = jp(r.root, p);
        if (jstr(d, "sip") && strcmp(jstr(d, "sip"), "10.40.0.1") == 0)
            ok = jint(d, "sport") == 2001 && jstr(d, "dip") && strcmp(jstr(d, "dip"), "10.40.0.3") == 0 &&
                 jint(d, "dport") == 8081;
    }
    CHECK(ok);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/dynamic?limit=1", T0, NULL);
    CHECK_EQ(jlen(r.root, "dynamic"), 1);
    CHECK_EQ(jint(r.root, "total"), 2);
    CHECK_EQ(jbool(r.root, "truncated"), 1);
    rfree(&r);
    CHECK_EQ(dyn_total("/api/v1/users/1/dynamic", T1), 0);
    EXPECT(400, "GET", "/api/v1/users/0/dynamic?limit=-1", T0, NULL);
    EXPECT(400, "DELETE", "/api/v1/users/0/dynamic?rule=abc", T0, NULL);
    /* 按规则号清除：worker 处理命令后消失 */
    CHECK_EQ(req(&r, "DELETE", "/api/v1/users/0/dynamic?rule=401", T0, NULL), 200);
    CHECK_EQ(jint(r.root, "queued"), 1);
    rfree(&r);
    for (int i = 0; i < 30; i++) {
        df_worker_tick(A.w[0]);
        usleep(10000);
    }
    CHECK_EQ(dyn_total("/api/v1/users/0/dynamic", T0), 2);   /* 规则号不匹配，不受影响 */
    EXPECT(200, "DELETE", "/api/v1/users/0/dynamic?rule=400", T0, NULL);
    for (int i = 0; i < 100 && dyn_total("/api/v1/users/0/dynamic", T0) != 0; i++) {
        df_worker_tick(A.w[0]);
        usleep(10000);
    }
    CHECK_EQ(dyn_total("/api/v1/users/0/dynamic", T0), 0);
    /* 老化：重新绑定后时间前进超过动态规则超时 */
    send_tcp(IP4(10, 40, 0, 1), IP4(10, 40, 0, 3), 2001, 8081, "SECRET again");
    CHECK_EQ(dyn_total("/api/v1/users/0/dynamic", T0), 1);
    EXPECT(200, "DELETE", "/api/v1/users/0/dynamic", T0, NULL);
    for (int i = 0; i < 100 && dyn_total("/api/v1/users/0/dynamic", T0) != 0; i++) {
        df_worker_tick(A.w[0]);
        usleep(10000);
    }
    CHECK_EQ(dyn_total("/api/v1/users/0/dynamic", T0), 0);
    send_tcp(IP4(10, 40, 0, 1), IP4(10, 40, 0, 3), 2001, 8081, "SECRET once more");
    CHECK_EQ(dyn_total("/api/v1/users/0/dynamic", T0), 1);
    NOW += 31;
    df_worker_set_time(A.w[0], NOW);
    CHECK_EQ(dyn_total("/api/v1/users/0/dynamic", T0), 0);
}

static void test_status(void)
{
    struct rsp r;
    const struct df_wstats *ws = df_worker_stats(A.w[0]);

    CHECK_EQ(req(&r, "GET", "/api/v1/status", ADM, NULL), 200);
    CHECK_STR(jstr(r.root, "version"), DF_VERSION);
    CHECK(jint(r.root, "uptime_s") >= 4 && jint(r.root, "uptime_s") < 3600);
    CHECK_EQ(jlen(r.root, "ports"), 3);
    CHECK_STR(jstr(r.root, "ports.0.name"), "in0");
    CHECK_STR(jstr(r.root, "ports.2.name"), "out2");
    CHECK_EQ(jbool(r.root, "ports.1.up"), 1);
    CHECK(jp(r.root, "ports.0.ipackets") == NULL);      /* 测试环境没有真实端口 */
    CHECK_EQ(jint(r.root, "workers"), 1);
    CHECK_EQ(jint(r.root, "totals.rx_pkts"), (long long)ws->rx_pkts);
    CHECK_EQ(jint(r.root, "totals.tx_pkts"), (long long)ws->tx_pkts);
    CHECK_EQ(jint(r.root, "totals.dyn_binds"), (long long)ws->dyn_binds);
    CHECK_EQ(jlen(r.root, "totals.tx_port"), 3);
    CHECK_EQ(jint(r.root, "ports.1.worker_tx_pkts"), (long long)ws->tx_port[1]);
    CHECK_EQ(jint(r.root, "flows.count"), df_flow_count(df_worker_flows(A.w[0])));
    CHECK(jint(r.root, "flows.capacity") >= 4096);
    CHECK_EQ(jlen(r.root, "users"), 2);
    CHECK_STR(jstr(r.root, "users.0.name"), "alice");
    CHECK_EQ(jint(r.root, "users.0.rules.total"), 9);
    CHECK_EQ(jint(r.root, "users.0.rules.keyword"), 2);
    CHECK_EQ(jint(r.root, "users.1.rules.mask"), 20);
    CHECK(jint(r.root, "store.commits") > 0);
    CHECK(jp(r.root, "store.last_build_us") != NULL);
    CHECK_EQ(jbool(r.root, "netflow.enabled"), 0);
    CHECK_EQ(jint(r.root, "netflow.records"), 0);
    CHECK_EQ(jbool(r.root, "persistent"), 1);
    rfree(&r);
    /* 用户 token 只看到自己的规则数 */
    CHECK_EQ(req(&r, "GET", "/api/v1/status", T1, NULL), 200);
    CHECK_EQ(jlen(r.root, "users"), 1);
    CHECK_EQ(jint(r.root, "users.0.index"), 1);
    CHECK_STR(jstr(r.root, "users.0.name"), "bob");
    rfree(&r);
    CHECK_EQ(req(&r, "GET", "/api/v1/workers", ADM, NULL), 200);
    CHECK_EQ(jlen(r.root, "workers"), 1);
    CHECK_EQ(jint(r.root, "workers.0.index"), 0);
    CHECK_EQ(jint(r.root, "workers.0.lcore"), 3);
    CHECK_EQ(jint(r.root, "workers.0.now"), NOW);
    CHECK_EQ(jint(r.root, "workers.0.rx_pkts"), (long long)ws->rx_pkts);
    CHECK_EQ(jint(r.root, "workers.0.flows"), df_flow_count(df_worker_flows(A.w[0])));
    CHECK(jint(r.root, "workers.0.kw_hits") > 0);
    rfree(&r);
    CHECK_EQ(req(&r, "GET", "/api/v1/users", ADM, NULL), 200);
    CHECK_EQ(jlen(r.root, "users"), 2);
    CHECK_STR(jstr(r.root, "users.1.name"), "bob");
    CHECK_EQ(jint(r.root, "users.1.rules"), 20);
    CHECK_EQ(jbool(r.root, "users.0.enabled"), 1);
    rfree(&r);
    CHECK_EQ(req(&r, "GET", "/api/v1/users/0", T0, NULL), 200);
    CHECK_EQ(jint(r.root, "index"), 0);
    CHECK_STR(jstr(r.root, "name"), "alice");
    CHECK_EQ(jint(r.root, "rules.exact.count"), 1);
    CHECK_EQ(jint(r.root, "rules.exact.limit_v4"), 1000);
    CHECK_EQ(jint(r.root, "rules.exact.limit_v6"), 1000);
    CHECK_EQ(jint(r.root, "rules.mask.limit"), 1000);
    CHECK_EQ(jint(r.root, "rules.combo.limit"), 50);
    CHECK_EQ(jint(r.root, "rules.total"), 9);
    CHECK_EQ(jint(r.root, "pending"), 0);
    rfree(&r);
}

/* ---------------- 用例：规则原地修改 ---------------- */

static void send_udp(uint32_t sip, uint32_t dip, uint16_t sp, uint16_t dp, const char *payload)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 17, sip, dip);
    pb_udp(&p, sp, dp);
    if (payload)
        pb_payload(&p, payload);
    pb_finish(&p);
    send_pkt(&p);
}

/* 发一个 UDP 报文，返回输出端口（没有输出返回 -1，多于一个返回 -2） */
static int udp_out(uint16_t dport)
{
    NCAP = 0;
    send_udp(IP4(10, 51, 0, 1), IP4(10, 51, 0, 2), 777, dport, "x");
    return NCAP == 0 ? -1 : NCAP > 1 ? -2 : CAP_PORT[0];
}

static int tcp_out(uint32_t sip, uint32_t dip, uint16_t sp, uint16_t dp)
{
    NCAP = 0;
    send_tcp(sip, dip, sp, dp, "x");
    return NCAP == 0 ? -1 : NCAP > 1 ? -2 : CAP_PORT[0];
}

#define X500B(dport, port) "\"type\":\"exact\",\"prio\":20,\"sip\":\"10.50.0.1\",\"dip\":\"10.50.0.2\",\"sport\":1," \
                           "\"dport\":" #dport ",\"proto\":\"tcp\",\"action\":{\"port\":\"" port "\"}"
#define X500(dport, port)  "{" X500B(dport, port) "}"
#define X500I(dport, port) "{\"id\":500," X500B(dport, port) "}"
#define M501(dport, port) "{\"id\":501,\"type\":\"mask\",\"prio\":30,\"dport\":" #dport ",\"proto\":\"udp\"," \
                          "\"action\":{\"port\":\"" port "\"}}"

static void test_replace(void)
{
    struct rsp r;
    const char *err;

    /* 用户 1 的默认动作会输出所有报文，测试期间禁用，输出端口只反映用户 0 */
    EXPECT(200, "PUT", "/api/v1/users/1/config", ADM, "{\"enabled\":false}");

    /* 精确规则：改五元组和动作，立即生效（请求体省略 id） */
    EXPECT(200, "POST", "/api/v1/users/0/rules", T0, X500I(2, "out1"));
    CHECK_EQ(tcp_out(IP4(10, 50, 0, 1), IP4(10, 50, 0, 2), 1, 2), 1);
    CHECK_EQ(req(&r, "PUT", "/api/v1/users/0/rules/500", T0, X500(3, "out2")), 200);
    CHECK_EQ(jint(r.root, "updated"), 1);
    CHECK_EQ(jbool(r.root, "immediate"), 1);
    CHECK_EQ(jbool(r.root, "committed"), 0);
    CHECK_EQ(jint(r.root, "pending"), 0);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/500", T0, NULL);
    CHECK_EQ(jint(r.root, "dport"), 3);
    CHECK_STR(jstr(r.root, "action.port"), "out2");
    CHECK_STR(jstr(r.root, "state"), "live");
    CHECK_EQ(jint(r.root, "stats.pkts"), 0);   /* 统计 100ms 写回一次，这里还没有 flush */
    rfree(&r);
    CHECK_EQ(tcp_out(IP4(10, 50, 0, 1), IP4(10, 50, 0, 2), 1, 3), 2);
    CHECK_EQ(tcp_out(IP4(10, 50, 0, 1), IP4(10, 50, 0, 2), 1, 2), -1);   /* 旧五元组（同一条流）不再命中 */
    df_worker_stats_flush(A.w[0]);
    req(&r, "GET", "/api/v1/users/0/rules/500", T0, NULL);
    CHECK_EQ(jint(r.root, "stats.pkts"), 2);   /* 规则下标不变，替换前后的命中都记在这条规则上 */
    rfree(&r);

    /* 带掩码规则：只改动作立即生效；改匹配条件先暂存，提交前旧版本继续生效 */
    EXPECT(200, "POST", "/api/v1/users/0/rules?commit=1", T0, M501(5010, "out1"));
    CHECK_EQ(udp_out(5010), 1);
    CHECK_EQ(req(&r, "PUT", "/api/v1/users/0/rules/501", T0, M501(5010, "out2")), 200);
    CHECK_EQ(jbool(r.root, "immediate"), 1);
    CHECK_EQ(jint(r.root, "pending"), 0);
    rfree(&r);
    CHECK_EQ(udp_out(5010), 2);
    CHECK_EQ(req(&r, "PUT", "/api/v1/users/0/rules/501", T0, M501(5011, "out2")), 200);
    CHECK_EQ(jbool(r.root, "immediate"), 0);
    CHECK_EQ(jint(r.root, "pending"), 1);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/501", T0, NULL);
    CHECK_STR(jstr(r.root, "state"), "pending_update");
    CHECK_EQ(jint(r.root, "dport"), 5011);              /* 查询返回新版本 */
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules?type=mask&limit=1000", T0, NULL);
    {
        unsigned seen = 0;
        for (unsigned i = 0; i < jlen(r.root, "rules"); i++) {
            char p[32];
            snprintf(p, sizeof(p), "rules.%u.id", i);
            seen += jint(r.root, p) == 501;
        }
        CHECK_EQ(seen, 1);                               /* 列表里每个规则号只出现一次 */
    }
    rfree(&r);
    CHECK_EQ(udp_out(5010), 2);
    CHECK_EQ(udp_out(5011), -1);
    EXPECT(200, "POST", "/api/v1/users/0/commit", T0, NULL);
    CHECK_EQ(udp_out(5011), 2);
    CHECK_EQ(udp_out(5010), -1);
    req(&r, "GET", "/api/v1/users/0/rules/501", T0, NULL);
    CHECK_STR(jstr(r.root, "state"), "live");
    rfree(&r);
    /* 回滚恢复旧版本 */
    EXPECT(200, "PUT", "/api/v1/users/0/rules/501", T0, M501(5012, "out1"));
    EXPECT(200, "POST", "/api/v1/users/0/rollback", T0, NULL);
    req(&r, "GET", "/api/v1/users/0/rules/501", T0, NULL);
    CHECK_STR(jstr(r.root, "state"), "live");
    CHECK_EQ(jint(r.root, "dport"), 5011);
    CHECK_STR(jstr(r.root, "action.port"), "out2");
    rfree(&r);
    CHECK_EQ(udp_out(5011), 2);

    /* 错误路径 */
    EXPECT(404, "PUT", "/api/v1/users/0/rules/99999", T0, X500(3, "out1"));
    CHECK_EQ(req(&r, "PUT", "/api/v1/users/0/rules/501", T0,
                 "{\"type\":\"keyword\",\"pattern\":\"str:ABC\",\"action\":{\"port\":\"out1\"}}"), 400);
    CHECK(jstr(r.root, "error") && strstr(jstr(r.root, "error"), "type cannot be changed"));
    rfree(&r);
    CHECK_EQ(req(&r, "PUT", "/api/v1/users/0/rules/502", T0, M501(5011, "out1")), 400);
    CHECK(jstr(r.root, "error") && strstr(jstr(r.root, "error"), "does not match"));
    rfree(&r);
    EXPECT(400, "PUT", "/api/v1/users/0/rules/501", T0, "[" M501(5011, "out1") "]");
    EXPECT(400, "PUT", "/api/v1/users/0/rules/501", T0, "{\"id\":501,\"type\":\"mask\",\"dprot\":1,\"action\":{\"port\":\"out1\"}}");
    EXPECT(400, "PUT", "/api/v1/users/0/rules/501", T0, "{\"id\":501,");
    EXPECT(400, "PUT", "/api/v1/users/0/rules/abc", T0, M501(5011, "out1"));
    EXPECT(400, "PUT", "/api/v1/users/0/rules/501?commit=x", T0, M501(5011, "out1"));
    EXPECT(400, "PUT", "/api/v1/users/0/rules/501", T0, "");
    EXPECT(403, "PUT", "/api/v1/users/0/rules/501", T1, M501(5011, "out1"));
    EXPECT(403, "PUT", "/api/v1/users/0/rules", T1, "[" M501(5011, "out1") "]");
    EXPECT(200, "DELETE", "/api/v1/users/0/rules/501", T0, NULL);
    CHECK_EQ(req(&r, "PUT", "/api/v1/users/0/rules/501", T0, M501(5013, "out1")), 409);
    CHECK(jstr(r.root, "error") && strstr(jstr(r.root, "error"), "pending deletion"));
    rfree(&r);
    EXPECT(200, "POST", "/api/v1/users/0/rollback", T0, NULL);
    EXPECT(400, "PUT", "/api/v1/users/0/rules", T0, "[" M501(5013, "out1") "," M501(5014, "out1") "]");   /* 重复 */
    EXPECT(400, "PUT", "/api/v1/users/0/rules", T0, "[]");
    EXPECT(400, "PUT", "/api/v1/users/0/rules", T0, "{\"rules\":5}");

    /* 批量：第三条五元组冲突，前两条（一条暂存、一条立即生效）都改回去 */
    EXPECT(200, "POST", "/api/v1/users/0/rules", T0,
           "{\"id\":502,\"type\":\"exact\",\"sip\":\"10.50.0.3\",\"dip\":\"10.50.0.4\",\"sport\":1,\"dport\":2,"
           "\"proto\":6,\"action\":{\"port\":\"out1\"}}");
    CHECK_EQ(req(&r, "PUT", "/api/v1/users/0/rules", T0,
                 "[" M501(5013, "out1") "," X500I(3, "out1") ","
                 "{\"id\":502,\"type\":\"exact\",\"sip\":\"10.50.0.1\",\"dip\":\"10.50.0.2\",\"sport\":1,\"dport\":3,"
                 "\"proto\":6,\"action\":{\"port\":\"out1\"}}]"), 409);
    err = jstr(r.root, "error");
    CHECK(err && strstr(err, "rule #3") && strstr(err, "id 502") && strstr(err, "already used by rule 500"));
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/501", T0, NULL);
    CHECK_STR(jstr(r.root, "state"), "live");
    CHECK_EQ(jint(r.root, "dport"), 5011);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/500", T0, NULL);
    CHECK_STR(jstr(r.root, "action.port"), "out2");
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0", T0, NULL);
    CHECK_EQ(jint(r.root, "pending"), 0);
    rfree(&r);
    CHECK_EQ(tcp_out(IP4(10, 50, 0, 1), IP4(10, 50, 0, 2), 1, 3), 2);
    /* 用户已有别的暂存修改时：撤销不能用回滚，那条暂存修改要保留 */
    EXPECT(200, "POST", "/api/v1/users/0/rules", T0, "{\"id\":503,\"type\":\"mask\",\"dport\":5030,\"action\":{\"port\":\"out1\"}}");
    CHECK_EQ(req(&r, "PUT", "/api/v1/users/0/rules", T0,
                 "{\"rules\":[" M501(5014, "out1") ",{\"id\":502,\"type\":\"exact\",\"sip\":\"10.50.0.1\","
                 "\"dip\":\"10.50.0.2\",\"sport\":1,\"dport\":3,\"proto\":6,\"action\":{\"port\":\"out1\"}}]}"), 409);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/503", T0, NULL);
    CHECK_STR(jstr(r.root, "state"), "pending_add");
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/501", T0, NULL);
    CHECK_EQ(jint(r.root, "dport"), 5011);                /* 内容已改回 */
    rfree(&r);
    CHECK_EQ(udp_out(5011), 2);
    EXPECT(200, "POST", "/api/v1/users/0/rollback", T0, NULL);
    EXPECT(404, "GET", "/api/v1/users/0/rules/503", T0, NULL);

    /* 批量 + 提交 */
    CHECK_EQ(req(&r, "PUT", "/api/v1/users/0/rules?commit=1", T0,
                 "{\"rules\":[" M501(5015, "out1") "," X500I(3, "out2") "]}"), 200);
    CHECK_EQ(jint(r.root, "updated"), 2);
    CHECK_EQ(jbool(r.root, "immediate"), 0);
    CHECK_EQ(jbool(r.root, "committed"), 1);
    CHECK(jp(r.root, "build_ms") != NULL);
    CHECK_EQ(jint(r.root, "pending"), 0);
    rfree(&r);
    CHECK_EQ(udp_out(5015), 1);
    /* 提交失败（关键字编译出错）：本次修改全部撤销 */
    EXPECT(200, "POST", "/api/v1/users/0/rules?commit=1", T0,
           "{\"id\":504,\"type\":\"keyword\",\"pattern\":\"str:REPLKW\",\"action\":{\"port\":\"out1\"}}");
    CHECK_EQ(req(&r, "PUT", "/api/v1/users/0/rules?commit=1", T0,
                 "[" M501(5016, "out1") ",{\"id\":504,\"type\":\"keyword\",\"pattern\":\"hex:41\",\"mask\":\"hex:00\","
                 "\"action\":{\"port\":\"out1\"}}]"), 400);
    CHECK(jstr(r.root, "error") && strstr(jstr(r.root, "error"), "none of the 2 rules were changed"));
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/504", T0, NULL);
    CHECK_STR(jstr(r.root, "state"), "live");
    CHECK(jstr(r.root, "pattern") && strstr(jstr(r.root, "pattern"), "5245504c4b57") != NULL);   /* "REPLKW" */
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/501", T0, NULL);
    CHECK_EQ(jint(r.root, "dport"), 5015);
    CHECK_STR(jstr(r.root, "state"), "live");
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0", T0, NULL);
    CHECK_EQ(jint(r.root, "pending"), 0);
    rfree(&r);
    /* 管理员可以改任何用户的规则 */
    EXPECT(200, "PUT", "/api/v1/users/alice/rules/501", ADM, M501(5015, "out2"));
    EXPECT(200, "PUT", "/api/v1/users/1/config", ADM, "{\"enabled\":true}");
}

/* ---------------- 用例：持久化 ---------------- */

static void env_restart(const char *dir)
{
    env_down();
    if (env_up(dir) < 0) {
        fprintf(stderr, "FATAL: environment restart with data_dir '%s' failed\n", dir);
        exit(1);
    }
}

static char *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    char *buf;
    long n;

    if (f == NULL)
        return NULL;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    buf = malloc((size_t)n + 1);
    if (buf && fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf);
        buf = NULL;
    }
    fclose(f);
    if (buf) {
        buf[n] = '\0';
        *len = (size_t)n;
    }
    return buf;
}

static long fsize(const char *path)
{
    struct stat sb;
    return stat(path, &sb) == 0 ? (long)sb.st_size : -1;
}

/* 遍历日志的每一行（必须都是 JSON 对象且带 op），回调给出解析结果 */
static unsigned scan_journal(const char *path, void (*fn)(const struct df_jval *op, void *ctx), void *ctx)
{
    size_t len = 0;
    char *buf = read_file(path, &len), *p, *nl;
    unsigned lines = 0;

    CHECK(buf != NULL);
    if (buf == NULL)
        return 0;
    CHECK(len == 0 || buf[len - 1] == '\n');
    for (p = buf; (nl = memchr(p, '\n', (size_t)(buf + len - p))) != NULL; p = nl + 1) {
        char err[128];
        struct df_jdoc *d = df_json_parse(p, (size_t)(nl - p), err, sizeof(err));
        t_checks++;
        if (d == NULL || df_json_str(df_json_root(d), "op", NULL) == NULL) {
            t_fail++;
            fprintf(stderr, "  FAIL journal %s line %u is not an operation: %.*s\n", path, lines + 1,
                    (int)DF_MIN(nl - p, 200), p);
        } else if (fn) {
            fn(df_json_root(d), ctx);
        }
        df_json_free(d);
        lines++;
    }
    free(buf);
    return lines;
}

struct jstat {
    uint8_t  added[1024];      /* 出现在 add 操作里的规则号（< 1024） */
    unsigned ops[9];           /* add del prio commit rollback encap config replace 其他 */
    int      proto_normalized;
    int      encap_e1;
};

static void jstat_cb(const struct df_jval *v, void *ctx)
{
    static const char *const names[] = {"add", "del", "prio", "commit", "rollback", "encap", "config", "replace"};
    struct jstat *s = ctx;
    const char *op = df_json_str(v, "op", "");
    unsigned k = 8;

    for (unsigned i = 0; i < 8; i++)
        if (strcmp(op, names[i]) == 0)
            k = i;
    s->ops[k]++;
    if (k == 0) {
        const struct df_jval *one = df_json_get(v, "rule"), *arr = df_json_get(v, "rules");
        unsigned n = arr && arr->type == DF_JARR ? arr->n : one ? 1 : 0;
        for (unsigned i = 0; i < n; i++) {
            const struct df_jval *r = arr && arr->type == DF_JARR ? &arr->u.kids[i] : one;
            long long id = jint(r, "id");
            if (id > 0 && id < 1024)
                s->added[id] = 1;
            if (id == 1 && jint(r, "proto") == 6 && jstr(r, "action.port"))
                s->proto_normalized = 1;
        }
    }
    if (k == 5 && jstr(v, "body.name") && strcmp(jstr(v, "body.name"), "e1") == 0)
        s->encap_e1 = 1;
}

static void append_raw(const char *path, const char *s, size_t n)
{
    FILE *f = fopen(path, "ab");
    CHECK(f != NULL);
    if (f) {
        CHECK_EQ(fwrite(s, 1, n, f), n);
        fclose(f);
    }
}

struct jlines {
    unsigned n;
    char     text[8][32];
    uint64_t lineno[8];
    int      fail_on;          /* 回调对这一行返回 -1 */
};

static int jlines_cb(void *ctx, const char *line, size_t len, uint64_t lineno)
{
    struct jlines *j = ctx;

    if (j->n < 8) {
        snprintf(j->text[j->n], sizeof(j->text[0]), "%.*s", (int)DF_MIN(len, 31), line);
        j->lineno[j->n] = lineno;
    }
    j->n++;
    return j->fail_on && (int)lineno == j->fail_on ? -1 : 0;
}

/* 直接测 df_journal：追加校验、回放行号、超长行、截断的半行、原子替换、加锁 */
static void test_journal_unit(void)
{
    char dir[512], path[600];
    struct df_err e = {{0}};
    struct df_journal_stats st;
    struct df_journal *j, *j2;
    struct jlines jl;
    char longl[3000];

    snprintf(dir, sizeof(dir), "%s/unit", JDIR2);
    rm_dir(dir);
    mkdir(JDIR2, 0700);
    mkdir(dir, 0700);
    j = df_journal_open(dir, 3, &e);
    CHECK(j != NULL);
    if (j == NULL)
        return;
    snprintf(path, sizeof(path), "%s/user3.journal", dir);
    CHECK_STR(df_journal_path(j), path);
    CHECK_EQ(df_journal_append(j, "a\n", 2, &e), 0);
    CHECK(df_journal_append(j, "b", 1, &e) < 0);             /* 必须以换行结尾 */
    CHECK(strstr(e.msg, "newline") != NULL);
    CHECK_EQ(df_journal_append(j, "c\r\n\nd\n", 6, &e), 0);   /* 多行、CRLF、空行 */
    CHECK_EQ(df_journal_append(j, "", 0, &e), 0);
    CHECK_EQ(df_journal_size(j), 8);
    CHECK_EQ(fsize(path), 8);
    j2 = df_journal_open(dir, 3, &e);                         /* 同一文件不能被打开两次 */
    CHECK(j2 == NULL && strstr(e.msg, "locked") != NULL);
    df_journal_close(j2);
    memset(&jl, 0, sizeof(jl));
    jl.fail_on = 4;
    CHECK_EQ(df_journal_replay(j, 1024, jlines_cb, &jl, &st, &e), 0);
    CHECK_EQ(jl.n, 3);
    CHECK_STR(jl.text[0], "a");
    CHECK_STR(jl.text[1], "c\r");
    CHECK_STR(jl.text[2], "d");
    CHECK(jl.lineno[0] == 1 && jl.lineno[1] == 2 && jl.lineno[2] == 4);
    CHECK(st.lines == 3 && st.bad == 1);
    /* 超长行按损坏处理，后面的行照常回放 */
    memset(longl, 'L', sizeof(longl) - 1);
    longl[sizeof(longl) - 1] = '\n';
    CHECK_EQ(df_journal_append(j, longl, sizeof(longl), &e), 0);
    CHECK_EQ(df_journal_append(j, "z\n", 2, &e), 0);
    memset(&jl, 0, sizeof(jl));
    CHECK_EQ(df_journal_replay(j, 1024, jlines_cb, &jl, &st, &e), 0);
    CHECK_EQ(jl.n, 4);
    CHECK_STR(jl.text[3], "z");
    CHECK_EQ(jl.lineno[3], 6);
    CHECK(st.lines == 5 && st.bad == 1);
    memset(&jl, 0, sizeof(jl));
    CHECK_EQ(df_journal_replay(j, 1 << 20, jlines_cb, &jl, &st, &e), 0);   /* 放宽上限后能读到 */
    CHECK(jl.n == 5 && st.bad == 0);
    /* 原子替换 */
    CHECK_EQ(df_journal_rewrite(j, "x\ny\n", 4, &e), 0);
    CHECK_EQ(df_journal_size(j), 4);
    CHECK(df_journal_rewrite(j, "x", 1, &e) < 0);
    CHECK_EQ(df_journal_append(j, "w\n", 2, &e), 0);          /* 替换后追加到新文件 */
    memset(&jl, 0, sizeof(jl));
    CHECK_EQ(df_journal_replay(j, 1024, jlines_cb, &jl, &st, &e), 0);
    CHECK(jl.n == 3 && strcmp(jl.text[2], "w") == 0);
    CHECK_EQ(fsize(path), 6);
    df_journal_close(j);
    /* 半行：重新打开时补换行，回放时作为单独一行（由调用方判定损坏） */
    append_raw(path, "tail", 4);
    j = df_journal_open(dir, 3, &e);
    CHECK(j != NULL);
    CHECK_EQ(fsize(path), 11);
    if (j) {
        CHECK_EQ(df_journal_append(j, "v\n", 2, &e), 0);
        memset(&jl, 0, sizeof(jl));
        CHECK_EQ(df_journal_replay(j, 1024, jlines_cb, &jl, &st, &e), 0);
        CHECK(jl.n == 5 && strcmp(jl.text[3], "tail") == 0 && strcmp(jl.text[4], "v") == 0);
        CHECK_EQ(df_journal_rewrite(j, "", 0, &e), 0);
        CHECK_EQ(fsize(path), 0);
        df_journal_close(j);
    }
    CHECK(df_journal_open("", 0, &e) == NULL);
    snprintf(path, sizeof(path), "%s/nonexistent/sub", dir);
    CHECK(df_journal_open(path, 0, &e) == NULL);
    rm_dir(dir);
}

static void test_journal_format(void)
{
    char path[512];
    struct jstat s;

    memset(&s, 0, sizeof(s));
    snprintf(path, sizeof(path), "%s/user0.journal", JDIR);
    CHECK(scan_journal(path, jstat_cb, &s) > 10);
    CHECK(s.added[1] && s.added[2] && s.added[3] && s.added[300] && s.added[400]);
    CHECK(!s.added[5] && !s.added[8] && !s.added[61] && !s.added[62]);   /* 失败的请求不写日志 */
    CHECK(s.proto_normalized);                                            /* "tcp" -> 6 */
    CHECK(s.ops[1] >= 1 && s.ops[3] >= 3 && s.ops[4] >= 2);
    CHECK(s.ops[7] >= 4);                                                 /* test_replace 的成功修改 */
    CHECK_EQ(s.ops[8], 0);
    memset(&s, 0, sizeof(s));
    snprintf(path, sizeof(path), "%s/user1.journal", JDIR);
    CHECK(scan_journal(path, jstat_cb, &s) > 5);
    CHECK(s.encap_e1);
    CHECK_EQ(s.ops[5], 2);
    CHECK_EQ(s.ops[6], 5);                    /* test_encap_config 3 次 + test_replace 2 次 */
    CHECK(s.ops[2] >= 2);
}

static void test_persist_full(void)
{
    char *before = dump_state(), *after;
    char p0[512];
    long sz;
    struct rsp r;

    snprintf(p0, sizeof(p0), "%s/user0.journal", JDIR);
    sz = fsize(p0);
    env_restart(JDIR);
    CHECK_EQ(fsize(p0), sz);                    /* 回放不写日志 */
    after = dump_state();
    CHECK(same_state(before, after));
    free(after);
    /* 数据面也恢复了：已提交的带掩码规则照常命中 */
    send_tcp(IP4(10, 31, 0, 1), IP4(10, 31, 0, 2), 3000, 5555, "x");
    df_worker_stats_flush(A.w[0]);
    req(&r, "GET", "/api/v1/users/0/rules/300", T0, NULL);
    CHECK_EQ(jint(r.root, "stats.pkts"), 1);
    rfree(&r);

    CHECK_EQ(req(&r, "POST", "/api/v1/snapshot", ADM, NULL), 200);
    CHECK_EQ(jlen(r.root, "users"), 2);
    CHECK(jint(r.root, "users.0.lines") >= 11);
    rfree(&r);
    CHECK(fsize(p0) < sz);                       /* 压缩后变小 */
    env_restart(JDIR);
    after = dump_state();
    CHECK(same_state(before, after));
    free(after);
    free(before);
}

static void test_persist_basic(void)
{
    char p0[512], *s1, *s2;
    struct rsp r;
    long sz;

    rm_dir(JDIR2);
    env_restart(JDIR2);
    snprintf(p0, sizeof(p0), "%s/user0.journal", JDIR2);
    CHECK_EQ(fsize(p0), 0);
    EXPECT(200, "POST", "/api/v1/users/0/encaps", T0, ENCAP_E1);
    EXPECT(200, "PUT", "/api/v1/users/0/config", T0, "{\"default_action\":{\"port\":\"out2\",\"encap\":\"e1\"}}");
    EXPECT(200, "PUT", "/api/v1/users/1/config", T1, "{\"enabled\":false}");
    EXPECT(200, "POST", "/api/v1/users/0/rules?commit=1", T0,
           "[" R_EXACT1 "," R_MASK2 "," R_KW3 ","
           "{\"id\":4,\"type\":\"combo\",\"prio\":3,\"conds\":[{\"type\":\"keyword\",\"pattern\":\"str:MAGIC\"},"
           "{\"type\":\"mask\",\"dport\":9000},{\"type\":\"host\",\"pattern\":\"bad.com\",\"not\":true}],"
           "\"action\":{\"port\":\"out1\",\"encap\":\"e1\",\"strip\":[\"vlan\"],\"sample\":4}}]");
    EXPECT(200, "PUT", "/api/v1/users/0/rules/2/prio", T0, "{\"prio\":42}");
    EXPECT(200, "POST", "/api/v1/users/0/prio", T0, "{\"items\":[{\"id\":3,\"prio\":43},{\"id\":1,\"prio\":41}]}");
    EXPECT(200, "POST", "/api/v1/users/0/rules", T0, "{\"id\":5,\"type\":\"mask\",\"dport\":5,\"action\":{\"port\":\"out1\"}}");
    EXPECT(200, "DELETE", "/api/v1/users/0/rules/3", T0, NULL);
    EXPECT(200, "POST", "/api/v1/users/1/rules?commit=1", T1, "{\"id\":9,\"type\":\"mask\",\"vlan\":\"10-20\","
           "\"smac\":\"02:00:00:00:00:01/ff:ff:ff:00:00:00\",\"action\":{\"group\":\"g\"}}");
    s1 = dump_state();
    sz = fsize(p0);

    env_restart(JDIR2);
    CHECK_EQ(fsize(p0), sz);
    s2 = dump_state();
    CHECK(same_state(s1, s2));
    free(s2);
    req(&r, "GET", "/api/v1/users/0/rules/2", T0, NULL);
    CHECK_EQ(jint(r.root, "prio"), 42);
    CHECK_STR(jstr(r.root, "state"), "live");
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/1", T0, NULL);
    CHECK_EQ(jint(r.root, "prio"), 41);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/3", T0, NULL);
    CHECK_EQ(jint(r.root, "prio"), 43);
    CHECK_STR(jstr(r.root, "state"), "pending_delete");
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/4", T0, NULL);
    CHECK_STR(jstr(r.root, "action.encap"), "e1");
    CHECK_EQ(jlen(r.root, "conds"), 3);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0/rules/5", T0, NULL);
    CHECK_STR(jstr(r.root, "state"), "pending_add");
    rfree(&r);
    req(&r, "GET", "/api/v1/users/0", T0, NULL);
    CHECK_STR(jstr(r.root, "default_action.port"), "out2");
    CHECK_STR(jstr(r.root, "default_action.encap"), "e1");
    CHECK_STR(jstr(r.root, "encaps.0.name"), "e1");
    CHECK_EQ(jint(r.root, "pending"), 2);
    rfree(&r);
    req(&r, "GET", "/api/v1/users/1", T1, NULL);
    CHECK_EQ(jbool(r.root, "enabled"), 0);
    rfree(&r);

    /* 快照：封装 1 + 配置 1 + 已发布 4 + commit 1 + 暂存的增 1、删 1 */
    CHECK_EQ(req(&r, "POST", "/api/v1/snapshot", ADM, NULL), 200);
    CHECK_EQ(jint(r.root, "users.0.lines"), 9);
    rfree(&r);
    CHECK_EQ(scan_journal(p0, NULL, NULL), 9);
    env_restart(JDIR2);
    s2 = dump_state();
    CHECK(same_state(s1, s2));
    free(s2);

    /* 坏数据：非 JSON、未知操作、非法规则、2MB 的垃圾行、末尾半行 —— 都跳过，照常启动 */
    {
        size_t big = (2u << 20);
        char *junk = malloc(big + 1);
        const char *bad = "this is not json\n{\"op\":\"bogus\"}\n[1,2]\n{\"op\":\"add\"}\n"
                          "{\"op\":\"add\",\"rule\":{\"id\":77,\"type\":\"mask\",\"sip\":\"bad\",\"action\":{\"port\":\"out1\"}}}\n"
                          "{\"op\":\"del\",\"id\":4242}\n{\"op\":\"prio\",\"id\":1}\n\n   \n";
        CHECK(junk != NULL);
        if (junk) {
            memset(junk, 'x', big);
            junk[big] = '\n';
            append_raw(p0, junk, big + 1);
            free(junk);
        }
        append_raw(p0, bad, strlen(bad));
        append_raw(p0, "{\"op\":\"add\",\"ru", 15);
    }
    env_restart(JDIR2);
    s2 = dump_state();
    CHECK(same_state(s1, s2));
    free(s2);
    EXPECT(404, "GET", "/api/v1/users/0/rules/77", T0, NULL);
    /* 回放时配置尽力生效：未知键、不存在的端口跳过，enabled 照常生效 */
    {
        const char *cfg = "{\"op\":\"config\",\"body\":{\"enabled\":true,\"default_action\":{\"port\":\"gone\"},\"later\":1}}\n";
        char p1[512];

        snprintf(p1, sizeof(p1), "%s/user1.journal", JDIR2);
        append_raw(p1, cfg, strlen(cfg));
        env_restart(JDIR2);
        req(&r, "GET", "/api/v1/users/1", T1, NULL);
        CHECK_EQ(jbool(r.root, "enabled"), 1);
        CHECK_STR(jstr(r.root, "default_action.verdict"), "drop");
        rfree(&r);
    }
    /* 补齐半行之后的追加照常可用 */
    EXPECT(200, "POST", "/api/v1/users/0/rules", T0, "{\"id\":6,\"type\":\"mask\",\"dport\":6,\"action\":{\"port\":\"out1\"}}");
    free(s1);
    s1 = dump_state();
    env_restart(JDIR2);
    s2 = dump_state();
    CHECK(same_state(s1, s2));
    free(s2);
    EXPECT(200, "GET", "/api/v1/users/0/rules/6", T0, NULL);
    /* 再压缩一次，坏数据清掉 */
    EXPECT(200, "POST", "/api/v1/snapshot", ADM, NULL);
    CHECK_EQ(scan_journal(p0, NULL, NULL), 10);
    env_restart(JDIR2);
    s2 = dump_state();
    CHECK(same_state(s1, s2));
    free(s2);
    free(s1);
}

/* 有暂存修改（pending_update）时：原始日志回放、快照后回放，状态都一致 */
static void test_persist_replace(void)
{
    char p0[512], *s1, *s2;
    struct rsp r;
    struct jstat js;

    rm_dir(JDIR3);
    env_restart(JDIR3);
    snprintf(p0, sizeof(p0), "%s/user0.journal", JDIR3);
    EXPECT(200, "POST", "/api/v1/users/0/rules?commit=1", T0,
           "[{\"id\":1,\"type\":\"mask\",\"prio\":5,\"dport\":6001,\"proto\":\"udp\",\"action\":{\"port\":\"out1\"}},"
           "{\"id\":2,\"type\":\"keyword\",\"pattern\":\"str:SNAPKW\",\"action\":{\"port\":\"out1\"}},"
           "{\"id\":3,\"type\":\"exact\",\"sip\":\"10.60.0.1\",\"dip\":\"10.60.0.2\",\"sport\":1,\"dport\":2,"
           "\"proto\":6,\"action\":{\"port\":\"out1\"}},"
           "{\"id\":5,\"type\":\"host\",\"pattern\":\"snap.example.com\",\"action\":{\"port\":\"out1\"}}]");
    /* 暂存：修改（匹配条件变了）、新增、删除；立即生效：精确规则改五元组、HOST 规则只改动作 */
    EXPECT(200, "PUT", "/api/v1/users/0/rules/1", T0,
           "{\"type\":\"mask\",\"prio\":6,\"dport\":6002,\"proto\":\"udp\",\"action\":{\"port\":\"out2\"}}");
    EXPECT(200, "POST", "/api/v1/users/0/rules", T0, "{\"id\":4,\"type\":\"mask\",\"dport\":6004,\"action\":{\"port\":\"out1\"}}");
    EXPECT(200, "DELETE", "/api/v1/users/0/rules/2", T0, NULL);
    EXPECT(200, "PUT", "/api/v1/users/0/rules/3", T0,
           "{\"type\":\"exact\",\"sip\":\"10.60.0.1\",\"dip\":\"10.60.0.2\",\"sport\":1,\"dport\":3,\"proto\":6,"
           "\"action\":{\"port\":\"out2\"}}");
    EXPECT(200, "PUT", "/api/v1/users/0/rules/5", T0,
           "{\"type\":\"host\",\"pattern\":\"snap.example.com\",\"action\":{\"port\":\"out2\"}}");
    req(&r, "GET", "/api/v1/users/0", T0, NULL);
    CHECK_EQ(jint(r.root, "pending"), 3);
    rfree(&r);
    s1 = dump_state();

    /* 原始日志回放 */
    env_restart(JDIR3);
    s2 = dump_state();
    CHECK(same_state(s1, s2));
    free(s2);
    CHECK_EQ(udp_out(6001), 1);                 /* 旧版本仍然生效 */
    CHECK_EQ(udp_out(6002), -1);
    CHECK_EQ(tcp_out(IP4(10, 60, 0, 1), IP4(10, 60, 0, 2), 1, 3), 2);

    /* 快照：配置 1 + 已发布 4（规则 1 是旧版本）+ commit 1 + 暂存的修改、新增、删除各 1 */
    CHECK_EQ(req(&r, "POST", "/api/v1/snapshot", ADM, NULL), 200);
    CHECK_EQ(jint(r.root, "users.0.lines"), 9);
    rfree(&r);
    memset(&js, 0, sizeof(js));
    CHECK_EQ(scan_journal(p0, jstat_cb, &js), 9);
    CHECK(js.ops[0] == 5 && js.ops[1] == 1 && js.ops[3] == 1 && js.ops[6] == 1 && js.ops[7] == 1);
    env_restart(JDIR3);
    s2 = dump_state();
    CHECK(same_state(s1, s2));
    free(s2);
    req(&r, "GET", "/api/v1/users/0/rules/1", T0, NULL);
    CHECK_STR(jstr(r.root, "state"), "pending_update");
    CHECK_EQ(jint(r.root, "dport"), 6002);
    rfree(&r);
    CHECK_EQ(udp_out(6001), 1);
    CHECK_EQ(udp_out(6002), -1);
    EXPECT(200, "POST", "/api/v1/users/0/commit", T0, NULL);
    CHECK_EQ(udp_out(6002), 2);
    CHECK_EQ(udp_out(6001), -1);
    EXPECT(404, "GET", "/api/v1/users/0/rules/2", T0, NULL);
    free(s1);
}

/* ---------------- 用例：全量导出 ---------------- */

/* 调导出接口并收集全部流式输出；abort_after > 0 时收到这么多段后模拟客户端断开 */
static char *export_collect(const char *url, const char *tok, int *status, unsigned *chunks, unsigned abort_after)
{
    struct df_http_req rq;
    struct df_http_resp rs;
    struct df_jw all;
    const char *qm = strchr(url, '?');
    char *res;
    int rc = 1;

    memset(&rq, 0, sizeof(rq));
    snprintf(rq.method, sizeof(rq.method), "GET");
    if (qm) {
        snprintf(rq.path, sizeof(rq.path), "%.*s", (int)(qm - url), url);
        snprintf(rq.query, sizeof(rq.query), "%s", qm + 1);
    } else {
        snprintf(rq.path, sizeof(rq.path), "%s", url);
    }
    snprintf(rq.auth, sizeof(rq.auth), "Bearer %s", tok);
    memset(&rs, 0xa5, sizeof(rs));                /* 处理函数必须自己初始化流式字段 */
    rs.status = 0;
    df_jw_init(&rs.body);
    df_api_handle(&A, &rq, &rs);
    *status = rs.status;
    *chunks = 0;
    df_jw_init(&all);
    df_jw_raw(&all, rs.body.buf ? rs.body.buf : "", rs.body.len);
    if (rs.stream) {
        while (rc > 0) {
            if (abort_after && *chunks >= abort_after)
                break;
            df_http_jw_reset(&rs.body);
            rc = rs.stream(rs.stream_ctx, &rs.body);
            CHECK(rc >= 0 && !rs.body.oom);
            df_jw_raw(&all, rs.body.buf ? rs.body.buf : "", rs.body.len);
            (*chunks)++;
        }
        rs.stream_done(rs.stream_ctx, rc == 0);
    }
    df_jw_free(&rs.body);
    res = strdup(all.buf ? all.buf : "");
    df_jw_free(&all);
    return res;
}

/*
 * 按 dfctl import 的逐行逻辑处理导出文本：第一行去掉行尾逗号补 } 是头部对象，第二行是 "rules":[，
 * 之后每行一条规则（去掉行尾逗号），最后一行 ]}。把规则按每批 batch 条加到用户 dst（不提交），
 * 最后提交。返回规则数，格式不对返回 -1。
 */
static long import_lines(const char *text, unsigned dst, unsigned batch, struct df_jdoc **head)
{
    const char *p = text, *nl;
    char url[96], err[128];
    struct df_jw b;
    long n = 0, inbatch = 0, line = 0;
    int closed = 0;

    snprintf(url, sizeof(url), "/api/v1/users/%u/rules", dst);
    *head = NULL;
    df_jw_init(&b);
    for (; (nl = strchr(p, '\n')) != NULL; p = nl + 1) {
        size_t len = (size_t)(nl - p);
        line++;
        if (line == 1) {
            char *h = malloc(len + 1);
            if (h == NULL || len < 2 || p[len - 1] != ',') {
                free(h);
                return -1;
            }
            memcpy(h, p, len - 1);
            h[len - 1] = '}';
            *head = df_json_parse(h, len, err, sizeof(err));
            free(h);
            if (*head == NULL)
                return -1;
            continue;
        }
        if (line == 2) {
            if (len != 9 || memcmp(p, "\"rules\":[", 9) != 0)
                return -1;
            continue;
        }
        if (closed)
            return -1;
        if (len == 2 && memcmp(p, "]}", 2) == 0) {
            closed = 1;
            continue;
        }
        {
            size_t l = len && p[len - 1] == ',' ? len - 1 : len;
            struct df_jdoc *d = df_json_parse(p, l, err, sizeof(err));
            if (d == NULL || df_json_root(d)->type != DF_JOBJ) {
                df_json_free(d);
                return -1;
            }
            df_json_free(d);
            df_jw_raw(&b, inbatch ? "," : "[", 1);
            df_jw_raw(&b, p, l);
        }
        n++;
        if (++inbatch == batch) {
            df_jw_raw(&b, "]", 1);
            if (EXPECT(200, "POST", url, ADM, b.buf) != 200)
                return -1;
            df_http_jw_reset(&b);
            inbatch = 0;
        }
    }
    if (*p != '\0' || !closed)
        return -1;
    if (inbatch) {
        df_jw_raw(&b, "]", 1);
        if (EXPECT(200, "POST", url, ADM, b.buf) != 200)
            return -1;
    }
    df_jw_free(&b);
    snprintf(url, sizeof(url), "/api/v1/users/%u/commit", dst);
    EXPECT(200, "POST", url, ADM, NULL);
    return n;
}

/* 导出文本里的规则，规范化后排序拼接（与用户、内部下标无关） */
static char *export_rules_canon(const char *text)
{
    char err[128];
    struct df_jdoc *d = df_json_parse(text, strlen(text), err, sizeof(err));
    const struct df_jval *rules = d ? jp(df_json_root(d), "rules") : NULL;
    struct df_jw out;
    char **items, *res;

    if (rules == NULL || rules->type != DF_JARR) {
        df_json_free(d);
        return strdup("?");
    }
    items = calloc(rules->n + 1, sizeof(char *));
    for (uint32_t i = 0; i < rules->n; i++) {
        struct df_jw w;
        df_jw_init(&w);
        jv_canon(&w, &rules->u.kids[i]);
        items[i] = strdup(w.buf);
        df_jw_free(&w);
    }
    qsort(items, rules->n, sizeof(char *), cmp_str);
    df_jw_init(&out);
    for (uint32_t i = 0; i < rules->n; i++) {
        df_jw_raw(&out, items[i], strlen(items[i]));
        df_jw_raw(&out, "\n", 1);
        free(items[i]);
    }
    free(items);
    res = strdup(out.buf ? out.buf : "");
    df_jw_free(&out);
    df_json_free(d);
    return res;
}

static void test_export(void)
{
    struct df_jdoc *d, *head = NULL;
    const struct df_jval *root;
    char *t0, *t1, *c0, *c1, err[128];
    unsigned chunks;
    int st;
    long n;

    rm_dir(JDIR3);
    env_restart(JDIR3);
    /* 空用户：只有头部、"rules":[ 和 ]} */
    t1 = export_collect("/api/v1/users/bob/export", T1, &st, &chunks, 0);
    CHECK_EQ(st, 200);
    CHECK(strstr(t1, ",\n\"rules\":[\n]}\n") != NULL);
    d = df_json_parse(t1, strlen(t1), err, sizeof(err));
    CHECK(d != NULL && jlen(df_json_root(d), "rules") == 0);
    df_json_free(d);
    free(t1);

    EXPECT(200, "POST", "/api/v1/users/0/encaps", T0, ENCAP_E1);
    EXPECT(200, "PUT", "/api/v1/users/0/config", T0, "{\"default_action\":{\"port\":\"out2\",\"encap\":\"e1\"}}");
    EXPECT(200, "POST", "/api/v1/users/0/rules?commit=1", T0,
           "[" R_EXACT1 "," R_MASK2 "," R_KW3 ","
           "{\"id\":4,\"type\":\"exact\",\"sip\":\"2001:db8::1\",\"dip\":\"2001:db8::2\",\"sport\":5,\"dport\":6,"
           "\"proto\":17,\"action\":{\"port\":\"out1\",\"encap\":\"e1\"}},"
           "{\"id\":5,\"type\":\"host\",\"pattern\":\"*.exp.example.com\",\"action\":{\"port\":\"out1\"}},"
           "{\"id\":6,\"type\":\"url\",\"match\":\"substr\",\"pattern\":\"/x?y=\\\"z\\\"\",\"action\":{\"port\":\"out1\"}},"
           "{\"id\":7,\"type\":\"combo\",\"prio\":3,\"any\":[[{\"type\":\"keyword\",\"pattern\":\"str:MAGIC\"},"
           "{\"type\":\"mask\",\"dport\":9000}],[{\"type\":\"sni\",\"pattern\":\"c.example.net\"},{\"type\":\"mask\",\"dport\":443,\"not\":true}]],"
           "\"action\":{\"group\":\"g\",\"strip\":[\"vlan\"],\"sample\":4}}]");
    add_mask_range(0, 1000, 900, 1);                       /* 超过一段（64KB），测多段输出 */
    /* 未提交的修改：新增不导出，删除和修改导出的是数据面上还在用的旧版本 */
    EXPECT(200, "POST", "/api/v1/users/0/rules", T0, "{\"id\":8,\"type\":\"mask\",\"dport\":8,\"action\":{\"port\":\"out1\"}}");
    EXPECT(200, "DELETE", "/api/v1/users/0/rules/5", T0, NULL);
    EXPECT(200, "PUT", "/api/v1/users/0/rules/2", T0, "{\"type\":\"mask\",\"prio\":50,\"dport\":81,\"action\":{\"port\":\"out2\"}}");

    t0 = export_collect("/api/v1/users/0/export", T0, &st, &chunks, 0);
    CHECK_EQ(st, 200);
    CHECK(chunks >= 2);
    d = df_json_parse(t0, strlen(t0), err, sizeof(err));
    CHECK(d != NULL);
    if (d == NULL) {
        fprintf(stderr, "  export is not valid JSON (%s): %.300s\n", err, t0);
        free(t0);
        return;
    }
    root = df_json_root(d);
    CHECK_STR(jstr(root, "format"), "dfwd-export");
    CHECK_EQ(jint(root, "version"), 1);
    CHECK_STR(jstr(root, "user"), "alice");
    CHECK_EQ(jint(root, "index"), 0);
    CHECK_STR(jstr(root, "type"), "all");
    CHECK(jstr(root, "exported_at") && strlen(jstr(root, "exported_at")) == 20);
    CHECK_EQ(jint(root, "pending"), 3);
    CHECK_EQ(jbool(root, "config.enabled"), 1);
    CHECK_STR(jstr(root, "config.default_action.encap"), "e1");
    CHECK_EQ(jlen(root, "encaps"), 1);
    CHECK_STR(jstr(root, "encaps.0.name"), "e1");
    CHECK(jp(root, "encaps.0.id") == NULL);
    CHECK_EQ(jlen(root, "rules"), 907);
    {
        int saw2 = 0, saw5 = 0, saw8 = 0;
        const struct df_jval *rules = jp(root, "rules");
        for (uint32_t i = 0; rules && i < rules->n; i++) {
            long long id = jint(&rules->u.kids[i], "id");
            CHECK(jp(&rules->u.kids[i], "state") == NULL);
            if (id == 2) {
                saw2 = 1;
                CHECK_EQ(jint(&rules->u.kids[i], "dport"), 80);      /* 旧版本 */
            }
            saw5 |= id == 5;
            saw8 |= id == 8;
        }
        CHECK(saw2 && saw5 && !saw8);
    }
    df_json_free(d);
    /* 按类型 */
    t1 = export_collect("/api/v1/users/alice/export?type=exact", ADM, &st, &chunks, 0);
    CHECK_EQ(st, 200);
    d = df_json_parse(t1, strlen(t1), err, sizeof(err));
    CHECK(d && jlen(df_json_root(d), "rules") == 2 && strcmp(jstr(df_json_root(d), "type"), "exact") == 0);
    df_json_free(d);
    free(t1);
    /* 错误与鉴权 */
    t1 = export_collect("/api/v1/users/0/export?type=bogus", T0, &st, &chunks, 0);
    CHECK_EQ(st, 400);
    free(t1);
    t1 = export_collect("/api/v1/users/0/export", T1, &st, &chunks, 0);
    CHECK_EQ(st, 403);
    CHECK_EQ(chunks, 0);
    free(t1);
    EXPECT(405, "POST", "/api/v1/users/0/export", ADM, "{}");
    /* 客户端中途断开：只调用 done，不再生成 */
    t1 = export_collect("/api/v1/users/0/export", T0, &st, &chunks, 1);
    CHECK(st == 200 && chunks == 1);
    free(t1);

    /* 按 import 的逐行逻辑导入到用户 1（每批 100 条），再导出比较 */
    EXPECT(200, "POST", "/api/v1/users/1/encaps", ADM, ENCAP_E1);
    n = import_lines(t0, 1, 100, &head);
    CHECK_EQ(n, 907);
    CHECK(head != NULL);
    if (head) {
        CHECK_STR(jstr(df_json_root(head), "format"), "dfwd-export");
        CHECK(jp(df_json_root(head), "rules") == NULL);
        {
            char *cfg = jv_dup_canon(jp(df_json_root(head), "config"));
            EXPECT(200, "PUT", "/api/v1/users/1/config", ADM, cfg);
            free(cfg);
        }
        df_json_free(head);
    }
    t1 = export_collect("/api/v1/users/1/export", ADM, &st, &chunks, 0);
    c0 = export_rules_canon(t0);
    c1 = export_rules_canon(t1);
    CHECK(strcmp(c0, c1) == 0);
    CHECK(strlen(c0) > 1000);
    d = df_json_parse(t1, strlen(t1), err, sizeof(err));
    CHECK(d && strcmp(jstr(df_json_root(d), "config.default_action.encap"), "e1") == 0);
    CHECK(d && jint(df_json_root(d), "pending") == 0);
    df_json_free(d);
    free(c0);
    free(c1);
    free(t0);
    free(t1);
}

/* ---------------- 用例：运行时修改 NetFlow ---------------- */

static int udp_listen_any(uint16_t *port)
{
    struct sockaddr_in sa;
    socklen_t sl = sizeof(sa);
    struct timeval tv = {.tv_sec = 0, .tv_usec = 200000};
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

    if (fd < 0)
        return -1;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || getsockname(fd, (struct sockaddr *)&sa, &sl) < 0) {
        close(fd);
        return -1;
    }
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    *port = ntohs(sa.sin_port);
    return fd;
}

/* 收一个导出报文（最多等 3 秒），返回长度 */
static ssize_t nf_recv(int fd, uint8_t *buf, size_t cap)
{
    for (int i = 0; i < 15; i++) {
        ssize_t n = recv(fd, buf, cap, 0);
        if (n > 0)
            return n;
    }
    return -1;
}

static void test_netflow(void)
{
    char body[256], p_sys[512];
    uint8_t pkt[2048];
    struct rsp r;
    uint16_t port = 0;
    ssize_t n;
    int fd, got_data = 0;

    rm_dir(JDIR3);
    env_restart(JDIR3);
    snprintf(p_sys, sizeof(p_sys), "%s/system.journal", JDIR3);
    CHECK_EQ(fsize(p_sys), 0);
    CHECK_EQ(req(&r, "GET", "/api/v1/system/netflow", ADM, NULL), 200);
    CHECK_EQ(jbool(r.root, "enabled"), 0);
    CHECK_EQ(jint(r.root, "version"), 9);
    CHECK_EQ(jlen(r.root, "collectors"), 0);
    CHECK_EQ(jint(r.root, "active_timeout"), 60);
    CHECK_EQ(jint(r.root, "template_interval"), 60);
    CHECK_EQ(jbool(r.root, "running"), 0);
    CHECK_STR(jstr(r.root, "source"), "config");
    rfree(&r);
    /* 只有管理员 */
    EXPECT(403, "GET", "/api/v1/system/netflow", T0, NULL);
    EXPECT(403, "PUT", "/api/v1/system/netflow", T1, "{\"enabled\":false}");
    EXPECT(405, "POST", "/api/v1/system/netflow", ADM, "{}");
    EXPECT(404, "GET", "/api/v1/system/nope", ADM, NULL);
    /* 校验与配置文件一致（错误信息带 netflow. 字段路径） */
    CHECK_EQ(req(&r, "PUT", "/api/v1/system/netflow", ADM, "{\"enabled\":true}"), 400);
    CHECK(jstr(r.root, "error") && strstr(jstr(r.root, "error"), "at least one collector"));
    rfree(&r);
    CHECK_EQ(req(&r, "PUT", "/api/v1/system/netflow", ADM, "{\"version\":7}"), 400);
    CHECK(jstr(r.root, "error") && strstr(jstr(r.root, "error"), "netflow.version"));
    rfree(&r);
    CHECK_EQ(req(&r, "PUT", "/api/v1/system/netflow", ADM, "{\"bogus\":1}"), 400);
    CHECK(jstr(r.root, "error") && strstr(jstr(r.root, "error"), "unknown field 'netflow.bogus'"));
    rfree(&r);
    EXPECT(400, "PUT", "/api/v1/system/netflow", ADM, "{\"collectors\":[\"1.2.3.4\"]}");
    EXPECT(400, "PUT", "/api/v1/system/netflow", ADM, "{\"collectors\":[\"1.2.3.4:5\",\"1.2.3.4:5\"]}");
    EXPECT(400, "PUT", "/api/v1/system/netflow", ADM, "{\"active_timeout\":0}");
    EXPECT(400, "PUT", "/api/v1/system/netflow", ADM, "{\"template_interval\":3601}");
    EXPECT(400, "PUT", "/api/v1/system/netflow", ADM, "[1]");
    EXPECT(400, "PUT", "/api/v1/system/netflow", ADM, "{\"enabled\":");
    EXPECT(400, "PUT", "/api/v1/system/netflow", ADM, "");
    CHECK_EQ(fsize(p_sys), 0);                  /* 失败的请求不写日志 */
    CHECK(A.nf == NULL);

    /* 打开：导出线程启动，worker 开始产生记录，采集器收到 IPFIX 报文 */
    fd = udp_listen_any(&port);
    CHECK(fd >= 0);
    snprintf(body, sizeof(body), "{\"enabled\":true,\"version\":\"ipfix\",\"collectors\":[\"127.0.0.1:%u\"],"
             "\"active_timeout\":1,\"source_id\":42,\"template_interval\":5}", port);
    CHECK_EQ(req(&r, "PUT", "/api/v1/system/netflow", ADM, body), 200);
    CHECK_EQ(jbool(r.root, "ok"), 1);
    CHECK_EQ(jbool(r.root, "netflow.enabled"), 1);
    CHECK_EQ(jint(r.root, "netflow.version"), 10);
    CHECK_EQ(jint(r.root, "netflow.source_id"), 42);
    CHECK_EQ(jbool(r.root, "netflow.running"), 1);
    CHECK_STR(jstr(r.root, "netflow.source"), "runtime");
    rfree(&r);
    CHECK(A.nf != NULL);
    CHECK_EQ(A.sh.nf_active_timeout, 1);
    send_udp(IP4(10, 70, 0, 1), IP4(10, 70, 0, 2), 1000, 2000, "nf");
    NOW += 2;
    send_udp(IP4(10, 70, 0, 1), IP4(10, 70, 0, 2), 1000, 2000, "nf");   /* 超过 active timeout：导出 */
    for (int i = 0; i < 5 && fd >= 0 && !got_data; i++) {
        n = nf_recv(fd, pkt, sizeof(pkt));
        CHECK(n >= 16);
        if (n < 16)
            break;
        CHECK_EQ(df_rd16(pkt), 10);                         /* IPFIX */
        CHECK_EQ(df_rd32(pkt + 12), 42);                    /* observation domain = source_id */
        got_data = n > 16 && df_rd16(pkt + 16) >= 256;      /* 数据集（set id >= 256），否则是模板 */
        for (ssize_t off = 16; !got_data && off + 4 <= n; off += df_rd16(pkt + off + 2) ? df_rd16(pkt + off + 2) : n)
            got_data = df_rd16(pkt + off) >= 256;
    }
    CHECK(got_data);
    req(&r, "GET", "/api/v1/status", ADM, NULL);
    CHECK_EQ(jbool(r.root, "netflow.enabled"), 1);
    rfree(&r);
    CHECK_EQ(scan_journal(p_sys, NULL, NULL), 1);

    /* 只改一个字段：其余保持；关闭后导出线程停止，worker 不再产生记录 */
    EXPECT(200, "PUT", "/api/v1/system/netflow", ADM, "{\"enabled\":false}");
    CHECK(A.nf == NULL);
    CHECK_EQ(A.sh.nf_active_timeout, 0);
    CHECK_EQ(req(&r, "GET", "/api/v1/system/netflow", ADM, NULL), 200);
    CHECK_EQ(jbool(r.root, "enabled"), 0);
    CHECK_EQ(jlen(r.root, "collectors"), 1);
    CHECK_EQ(jint(r.root, "version"), 10);
    CHECK_STR(jstr(r.root, "source"), "runtime");
    rfree(&r);
    {
        uint64_t before = df_worker_stats(A.w[0])->nf_records;
        NOW += 2;
        send_udp(IP4(10, 70, 0, 1), IP4(10, 70, 0, 2), 1000, 2000, "nf");
        CHECK_EQ(df_worker_stats(A.w[0])->nf_records, before);
    }
    snprintf(body, sizeof(body), "{\"enabled\":true,\"version\":5,\"active_timeout\":30}");
    EXPECT(200, "PUT", "/api/v1/system/netflow", ADM, body);
    CHECK(A.nf != NULL);
    CHECK_EQ(A.sh.nf_active_timeout, 30);
    CHECK_EQ(scan_journal(p_sys, NULL, NULL), 3);

    /* 重启：系统日志覆盖配置文件的 netflow 段（导出线程由 main.c 按最终设置启动） */
    env_restart(JDIR3);
    CHECK_EQ(req(&r, "GET", "/api/v1/system/netflow", ADM, NULL), 200);
    CHECK_EQ(jbool(r.root, "enabled"), 1);
    CHECK_EQ(jint(r.root, "version"), 5);
    CHECK_EQ(jint(r.root, "active_timeout"), 30);
    CHECK_EQ(jint(r.root, "source_id"), 42);
    CHECK_EQ(jlen(r.root, "collectors"), 1);
    CHECK_STR(jstr(r.root, "source"), "runtime");
    rfree(&r);
    CHECK_EQ(A.sh.nf_active_timeout, 30);
    CHECK(A.cfg.nf_enabled == 1 && A.cfg.nf.version == 5);
    /* 快照把系统日志压缩成一行 */
    CHECK_EQ(req(&r, "POST", "/api/v1/snapshot", ADM, NULL), 200);
    CHECK_EQ(jint(r.root, "system.lines"), 1);
    rfree(&r);
    CHECK_EQ(scan_journal(p_sys, NULL, NULL), 1);
    /* 坏行跳过，后面的有效行照常生效 */
    {
        const char *junk = "garbage\n{\"op\":\"other\"}\n{\"op\":\"netflow\",\"body\":{\"version\":8}}\n"
                           "{\"op\":\"netflow\",\"body\":{\"enabled\":false,\"template_interval\":7}}\n";
        append_raw(p_sys, junk, strlen(junk));
    }
    env_restart(JDIR3);
    CHECK_EQ(req(&r, "GET", "/api/v1/system/netflow", ADM, NULL), 200);
    CHECK_EQ(jbool(r.root, "enabled"), 0);
    CHECK_EQ(jint(r.root, "version"), 5);
    CHECK_EQ(jint(r.root, "template_interval"), 7);
    rfree(&r);
    CHECK_EQ(A.sh.nf_active_timeout, 0);
    if (fd >= 0)
        close(fd);
}

/* ---------------- 用例：流查询 ---------------- */

static unsigned POLLS;

/* 控制线程等应答时同步驱动 worker 处理命令（确定性：第一次调用就处理完） */
static void drive_workers(struct df_app *a)
{
    POLLS++;
    for (unsigned i = 0; i < a->nworkers; i++)
        df_worker_cmd_poll(a->w[i]);
}

static void send_http(uint32_t sip, uint32_t dip, uint16_t sp, uint16_t dp, const char *host)
{
    char req[256];

    snprintf(req, sizeof(req), "GET /index.html HTTP/1.1\r\nHost: %s\r\nUser-Agent: t\r\n\r\n", host);
    send_tcp(sip, dip, sp, dp, req);
}

static const struct df_jval *flow_user(const struct df_jval *flow, unsigned u)
{
    char p[32];
    snprintf(p, sizeof(p), "users.%u", u);
    return jp(flow, p);
}

static void test_flows(void)
{
    const struct df_jval *f, *fu;
    struct rsp r;
    const char *q;

    env_restart("");
    A.worker_poll = drive_workers;
    EXPECT(200, "POST", "/api/v1/users/0/rules?commit=1", T0,
           "[{\"id\":10,\"type\":\"exact\",\"prio\":50,\"sip\":\"10.80.0.9\",\"dip\":\"10.80.0.2\",\"sport\":2000,\"dport\":80,"
           "\"proto\":6,\"action\":{\"port\":\"out1\"}},"
           "{\"id\":11,\"type\":\"mask\",\"prio\":60,\"dport\":80,\"action\":{\"port\":\"out2\"}},"
           "{\"id\":12,\"type\":\"keyword\",\"prio\":5,\"pattern\":\"str:SECRET\","
           "\"action\":{\"port\":\"out1\",\"bind_dynamic\":true,\"dynamic_timeout\":40}},"
           "{\"id\":13,\"type\":\"host\",\"prio\":70,\"pattern\":\"*.flow.example.com\",\"action\":{\"port\":\"out2\"}}]");
    EXPECT(200, "POST", "/api/v1/users/1/rules?commit=1", T1,
           "{\"id\":20,\"type\":\"mask\",\"prio\":1,\"dip\":\"10.80.0.0/24\",\"action\":{\"port\":\"out1\"}}");
    /* 发起方 10.80.0.9 大于应答方：规范化 key 交换了方向 */
    send_http(IP4(10, 80, 0, 9), IP4(10, 80, 0, 2), 2000, 80, "www.flow.example.com");
    send_tcp(IP4(10, 80, 0, 2), IP4(10, 80, 0, 9), 80, 2000, "HTTP/1.1 200 OK\r\n\r\n");
    send_tcp(IP4(10, 80, 0, 9), IP4(10, 80, 0, 2), 2000, 80, "xxSECRETxx");
    send_tcp(IP4(10, 80, 0, 1), IP4(10, 80, 0, 3), 3000, 443, "small");

    /* 反方向的五元组也能查到；输出发起方在前 */
    POLLS = 0;
    q = "/api/v1/flows?sip=10.80.0.2&dip=10.80.0.9&sport=80&dport=2000&proto=tcp";
    CHECK_EQ(req(&r, "GET", q, ADM, NULL), 200);
    CHECK(POLLS >= 1);
    CHECK_EQ(jlen(r.root, "flows"), 1);
    CHECK_EQ(jint(r.root, "workers"), 1);
    f = jp(r.root, "flows.0");
    CHECK_EQ(jint(f, "worker"), 0);
    CHECK_EQ(jint(f, "family"), 4);
    CHECK_EQ(jint(f, "proto"), 6);
    CHECK_STR(jstr(f, "sip"), "10.80.0.9");
    CHECK_EQ(jint(f, "sport"), 2000);
    CHECK_STR(jstr(f, "dip"), "10.80.0.2");
    CHECK_EQ(jint(f, "dport"), 80);
    CHECK_EQ(jint(f, "pkts.0"), 2);
    CHECK_EQ(jint(f, "pkts.1"), 1);
    CHECK(jint(f, "bytes.0") > 100 && jint(f, "bytes.1") > 50);
    CHECK_EQ(jint(f, "tcp_flags.0"), 0x18);
    CHECK_EQ(jlen(f, "tcp_state"), 0);
    CHECK(jint(f, "first_seen_ms") > 1600000000000LL);
    CHECK(jint(f, "last_seen_ms") >= jint(f, "first_seen_ms"));
    CHECK(jint(f, "expires_in_s") > 0);
    CHECK_STR(jstr(f, "info_state"), "done");
    fu = flow_user(f, 0);
    CHECK_EQ(jint(fu, "index"), 0);
    CHECK_EQ(jint(fu, "exact.0"), 10);                 /* 发起方向命中精确规则 */
    CHECK(jp(fu, "exact.1") && jp(fu, "exact.1")->type == DF_JNULL);   /* 反方向没有精确规则 */
    CHECK_EQ(jint(fu, "acl.0"), 11);
    CHECK_EQ(jint(fu, "acl.1"), -1);                   /* 反方向 dport 是 2000，不命中 */
    CHECK(jp(fu, "acl.1") && jp(fu, "acl.1")->type == DF_JNULL);
    CHECK_EQ(jint(fu, "dynamic.rule"), 12);
    CHECK_EQ(jint(fu, "dynamic.remaining_s"), 40);
    CHECK_EQ(jint(fu, "info"), 13);
    fu = flow_user(f, 1);
    CHECK_EQ(jint(fu, "acl.0"), 20);
    CHECK(jp(fu, "dynamic") && jp(fu, "dynamic")->type == DF_JNULL);
    rfree(&r);
    /* 规则变化后缓存显示为过期 */
    EXPECT(200, "PUT", "/api/v1/users/0/rules/10", T0,
           "{\"type\":\"exact\",\"prio\":50,\"sip\":\"10.80.0.9\",\"dip\":\"10.80.0.2\",\"sport\":2000,\"dport\":81,"
           "\"proto\":6,\"action\":{\"port\":\"out1\"}}");
    req(&r, "GET", q, ADM, NULL);
    CHECK_STR(jstr(r.root, "flows.0.users.0.exact.0"), "stale");
    CHECK_EQ(jint(r.root, "flows.0.users.0.acl.0"), 11);
    rfree(&r);
    /* 查不到：空列表 */
    CHECK_EQ(req(&r, "GET", "/api/v1/flows?sip=10.80.0.2&dip=10.80.0.9&sport=80&dport=2001&proto=tcp", ADM, NULL), 200);
    CHECK_EQ(jlen(r.root, "flows"), 0);
    rfree(&r);
    EXPECT(200, "GET", "/api/v1/flows?sip=10.80.0.2&dip=10.80.0.9&sport=80&dport=2000&proto=udp", ADM, NULL);
    EXPECT(200, "GET", "/api/v1/flows?sip=2001:db8::1&dip=2001:db8::2&sport=1&dport=2&proto=17", ADM, NULL);
    /* top：按字节数 */
    CHECK_EQ(req(&r, "GET", "/api/v1/flows?top=5", ADM, NULL), 200);
    CHECK_EQ(jlen(r.root, "flows"), 2);
    CHECK_EQ(jint(r.root, "scanned"), 2);
    CHECK_STR(jstr(r.root, "flows.0.sip"), "10.80.0.9");
    CHECK_STR(jstr(r.root, "flows.1.sip"), "10.80.0.1");
    CHECK_EQ(jint(r.root, "flows.1.dport"), 443);
    rfree(&r);
    CHECK_EQ(req(&r, "GET", "/api/v1/flows?top=1", ADM, NULL), 200);
    CHECK_EQ(jlen(r.root, "flows"), 1);
    CHECK_STR(jstr(r.root, "flows.0.sip"), "10.80.0.9");
    rfree(&r);
    /* 参数错误与鉴权 */
    EXPECT(400, "GET", "/api/v1/flows", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/flows?sip=10.80.0.2&dip=10.80.0.9&sport=80&dport=2000", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/flows?sip=10.80.0.300&dip=10.80.0.9&sport=80&dport=2000&proto=tcp", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/flows?sip=10.80.0.2&dip=2001:db8::1&sport=80&dport=2000&proto=tcp", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/flows?sip=10.80.0.2&dip=10.80.0.9&sport=65536&dport=2000&proto=tcp", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/flows?sip=10.80.0.2&dip=10.80.0.9&sport=80&dport=-1&proto=tcp", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/flows?sip=10.80.0.2&dip=10.80.0.9&sport=80&dport=2000&proto=icmp", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/flows?sip=10.80.0.2&dip=10.80.0.9&sport=80&dport=2000&proto=1", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/flows?top=0", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/flows?top=101", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/flows?top=x", ADM, NULL);
    EXPECT(400, "GET", "/api/v1/flows?top=3&sip=1.1.1.1", ADM, NULL);
    EXPECT(403, "GET", "/api/v1/flows?top=3", T0, NULL);
    EXPECT(405, "POST", "/api/v1/flows", ADM, "{}");

    /* 超时：worker 不处理命令时 1 秒后返回 504；迟到的命令不再写应答区 */
    {
        struct df_flowq *fq = df_worker_flowq(A.w[0]);
        uint32_t done0 = fq->done, seq;
        uint64_t t0 = now_ms();

        A.worker_poll = NULL;
        CHECK_EQ(req(&r, "GET", "/api/v1/flows?top=3", ADM, NULL), 504);
        CHECK(jstr(r.root, "error") && strstr(jstr(r.root, "error"), "did not answer"));
        rfree(&r);
        CHECK(now_ms() - t0 >= 1000);
        seq = A.flowq_seq;
        CHECK_EQ(fq->req, 0);
        CHECK_EQ(fq->done, done0);
        df_worker_cmd_poll(A.w[0]);                 /* 迟到的命令：控制线程已放弃，不写 */
        CHECK_EQ(fq->done, done0);
        CHECK(fq->done != seq);
        A.worker_poll = drive_workers;
        CHECK_EQ(req(&r, "GET", "/api/v1/flows?top=3", ADM, NULL), 200);
        CHECK_EQ(jlen(r.root, "flows"), 2);
        rfree(&r);
        CHECK_EQ(fq->done, A.flowq_seq);
    }
    /* 应答到达前又来了新请求（模拟超时后立即重试）：旧序号的命令不写，新请求拿到自己的结果 */
    {
        struct df_flowq *fq = df_worker_flowq(A.w[0]);
        struct df_cmd c;

        memset(&c, 0, sizeof(c));
        c.op = DF_CMD_FLOW_TOP;
        c.arg = 1;
        c.seq = 7777;                               /* 控制线程没在等这个序号 */
        CHECK_EQ(df_worker_cmd(A.w[0], &c), 0);
        CHECK_EQ(req(&r, "GET", "/api/v1/flows?top=2", ADM, NULL), 200);
        CHECK_EQ(jlen(r.root, "flows"), 2);
        rfree(&r);
        CHECK(fq->done != 7777);
    }
    A.worker_poll = NULL;
}

/* ---------------- 用例：报文命中测试 ---------------- */

/* 第 i 个报文里用户 u 的候选规则中有没有 id（source 非空时还要求来源一致） */
static int has_cand(const struct df_jval *pkt, unsigned u, long long id, const char *source)
{
    const struct df_jval *c;
    char p[48];

    snprintf(p, sizeof(p), "users.%u.candidates", u);
    c = jp(pkt, p);
    for (uint32_t i = 0; c && c->type == DF_JARR && i < c->n; i++)
        if (jint(&c->u.kids[i], "id") == id &&
            (source == NULL || (jstr(&c->u.kids[i], "source") && strcmp(jstr(&c->u.kids[i], "source"), source) == 0)))
            return 1;
    return 0;
}

static void test_trace(void)
{
    const struct df_jval *p;
    struct rsp r;
    uint64_t rx0;
    unsigned flows0;
    char big[9100];

    env_restart("");
    EXPECT(200, "POST", "/api/v1/users/0/rules?commit=1", T0,
           "[{\"id\":1,\"type\":\"exact\",\"prio\":50,\"sip\":\"10.90.0.1\",\"dip\":\"10.90.0.2\",\"sport\":1000,\"dport\":80,"
           "\"proto\":\"tcp\",\"action\":{\"port\":\"out1\"}},"
           "{\"id\":2,\"type\":\"mask\",\"prio\":60,\"dport\":80,\"action\":{\"port\":\"out2\"}},"
           "{\"id\":3,\"type\":\"keyword\",\"prio\":5,\"pattern\":\"str:SECRET\","
           "\"action\":{\"port\":\"out1\",\"bind_dynamic\":true,\"dynamic_timeout\":50}},"
           "{\"id\":4,\"type\":\"host\",\"prio\":70,\"pattern\":\"*.trace.example.com\",\"action\":{\"port\":\"out1\"}},"
           "{\"id\":5,\"type\":\"sni\",\"prio\":71,\"pattern\":\"secure.trace.example.net\",\"action\":{\"group\":\"g\"}},"
           "{\"id\":6,\"type\":\"mask\",\"prio\":40,\"dport\":81,\"tcp_flags\":\"0x02/0x02\",\"action\":{\"verdict\":\"drop\"}}]");
    EXPECT(200, "POST", "/api/v1/users/1/rules?commit=1", T1,
           "{\"id\":20,\"type\":\"mask\",\"prio\":1,\"dip\":\"10.90.0.0/16\",\"action\":{\"port\":\"out2\",\"truncate\":64}}");
    /* 未提交的规则不参与 */
    EXPECT(200, "POST", "/api/v1/users/0/rules", T0, "{\"id\":7,\"type\":\"mask\",\"prio\":1,\"dport\":80,\"action\":{\"port\":\"out1\"}}");
    rx0 = df_worker_stats(A.w[0])->rx_pkts;
    flows0 = df_flow_count(df_worker_flows(A.w[0]));

    /* 单个报文：两个用户各自的候选、胜出、动作、输出 */
    CHECK_EQ(req(&r, "POST", "/api/v1/trace", ADM,
                 "{\"sip\":\"10.90.0.1\",\"dip\":\"10.90.0.2\",\"sport\":1000,\"dport\":80,\"payload\":\"str:hello\"}"), 200);
    CHECK_EQ(jlen(r.root, "packets"), 1);
    p = jp(r.root, "packets.0");
    CHECK_EQ(jint(p, "len"), 14 + 20 + 20 + 5);
    CHECK_STR(jstr(p, "in_port"), "in0");
    CHECK_EQ(jlen(p, "parse.layers"), 3);
    CHECK_STR(jstr(p, "parse.layers.0.type"), "eth");
    CHECK_STR(jstr(p, "parse.layers.1.type"), "ipv4");
    CHECK_STR(jstr(p, "parse.layers.2.type"), "tcp");
    CHECK_EQ(jint(p, "parse.layers.2.off"), 34);
    CHECK_STR(jstr(p, "parse.anomaly"), "none");
    CHECK_STR(jstr(p, "parse.match.sip"), "10.90.0.1");
    CHECK_EQ(jint(p, "parse.match.dport"), 80);
    CHECK_EQ(jint(p, "parse.payload_len"), 5);
    CHECK_EQ(jint(p, "parse.tcp_flags"), 0x18);
    CHECK_STR(jstr(p, "flow.state"), "new");
    CHECK_STR(jstr(p, "flow.dir"), "orig");
    CHECK_EQ(jint(p, "flow.after.pkts.0"), 1);
    CHECK_EQ(jlen(p, "users"), 2);
    CHECK(has_cand(p, 0, 1, "exact") && has_cand(p, 0, 2, "acl") && !has_cand(p, 0, 7, NULL));
    CHECK_EQ(jint(p, "users.0.winner.id"), 1);
    CHECK_STR(jstr(p, "users.0.winner.type"), "exact");
    CHECK_STR(jstr(p, "users.0.result"), "forward");
    CHECK_STR(jstr(p, "users.0.verdict"), "forward");
    CHECK_STR(jstr(p, "users.0.action.port"), "out1");
    CHECK_STR(jstr(p, "users.0.output.port"), "out1");
    CHECK_EQ(jint(p, "users.0.output.len"), 59);
    CHECK(jstr(p, "users.0.output.head") && strlen(jstr(p, "users.0.output.head")) == 118);
    CHECK_EQ(jbool(p, "users.0.default_action"), 0);
    CHECK_EQ(jint(p, "users.1.winner.id"), 20);
    CHECK_STR(jstr(p, "users.1.output.port"), "out2");
    CHECK_EQ(jint(p, "users.1.output.len"), 59);            /* 59 字节小于截断长度 64 */
    rfree(&r);

    /* 多报文共享流状态：关键字命中后绑定动态规则，下一个报文从动态规则命中；结果按流缓存 */
    CHECK_EQ(req(&r, "POST", "/api/v1/trace", ADM,
                 "{\"packets\":[{\"sip\":\"10.90.0.1\",\"dip\":\"10.90.0.2\",\"sport\":1000,\"dport\":80,\"payload\":\"str:xxSECRETxx\"},"
                 "{\"sip\":\"10.90.0.2\",\"dip\":\"10.90.0.1\",\"sport\":80,\"dport\":1000,\"payload\":\"hex:48545450\"},"
                 "{\"sip\":\"10.90.0.1\",\"dip\":\"10.90.0.2\",\"sport\":1000,\"dport\":80,\"payload\":\"str:more\"}]}"), 200);
    CHECK_EQ(jlen(r.root, "packets"), 3);
    p = jp(r.root, "packets.0");
    CHECK(has_cand(p, 0, 3, "keyword"));
    CHECK_EQ(jint(p, "users.0.winner.id"), 3);
    CHECK_EQ(jint(p, "users.0.dynamic_bound.id"), 3);
    CHECK_EQ(jint(p, "flow.after.users.0.dynamic.rule"), 3);
    CHECK_EQ(jint(p, "flow.after.users.0.dynamic.remaining_s"), 50);
    p = jp(r.root, "packets.1");
    CHECK_STR(jstr(p, "flow.state"), "existing");
    CHECK_STR(jstr(p, "flow.dir"), "reply");
    CHECK(has_cand(p, 0, 3, "dynamic"));
    CHECK_EQ(jint(p, "users.0.winner.id"), 3);
    p = jp(r.root, "packets.2");
    CHECK(has_cand(p, 0, 1, "exact"));
    {
        const struct df_jval *c = jp(p, "users.0.candidates");
        int cached = 0;
        for (uint32_t i = 0; c && i < c->n; i++)
            if (jint(&c->u.kids[i], "id") == 1)
                cached = jbool(&c->u.kids[i], "cached");
        CHECK_EQ(cached, 1);                                  /* 同一方向第二个报文：精确规则结果来自流缓存 */
    }
    CHECK_EQ(jint(p, "flow.after.pkts.0"), 2);
    CHECK_EQ(jint(p, "flow.after.pkts.1"), 1);
    rfree(&r);
    /* 每个请求开始前清空流表 */
    CHECK_EQ(req(&r, "POST", "/api/v1/trace", ADM,
                 "{\"sip\":\"10.90.0.1\",\"dip\":\"10.90.0.2\",\"sport\":1000,\"dport\":80,\"payload\":\"str:again\"}"), 200);
    CHECK_STR(jstr(r.root, "packets.0.flow.state"), "new");
    CHECK(!has_cand(jp(r.root, "packets.0"), 0, 3, NULL));
    rfree(&r);

    /* TLS ClientHello 分两段：第一段识别不出 SNI，第二段重组后命中 */
    CHECK_EQ(req(&r, "POST", "/api/v1/trace", ADM,
                 "{\"sip\":\"10.90.1.1\",\"dip\":\"10.90.1.2\",\"tls_sni\":\"secure.trace.example.net\",\"tls_split\":true}"), 200);
    CHECK_EQ(jlen(r.root, "packets"), 2);
    CHECK_EQ(jint(r.root, "packets.0.segment"), 0);
    CHECK_EQ(jint(r.root, "packets.1.segment"), 1);
    CHECK_EQ(jint(r.root, "packets.1.packet"), 0);
    CHECK_EQ(jint(r.root, "packets.0.parse.match.dport"), 443);
    CHECK_STR(jstr(r.root, "packets.0.flow.after.info_state"), "pending");
    CHECK(!has_cand(jp(r.root, "packets.0"), 0, 5, NULL));
    CHECK_STR(jstr(r.root, "packets.0.users.0.result"), "no_match");
    CHECK(has_cand(jp(r.root, "packets.1"), 0, 5, "info"));
    CHECK_EQ(jint(r.root, "packets.1.users.0.winner.id"), 5);
    CHECK_STR(jstr(r.root, "packets.1.users.0.action.group"), "g");
    CHECK_STR(jstr(r.root, "packets.1.users.0.result"), "forward");
    CHECK_STR(jstr(r.root, "packets.1.flow.after.info_state"), "done");
    CHECK_EQ(jint(r.root, "packets.1.flow.after.users.0.info"), 5);
    rfree(&r);
    /* HTTP Host：HOST 规则和端口规则都是候选，优先级高的胜出 */
    CHECK_EQ(req(&r, "POST", "/api/v1/trace", ADM,
                 "{\"sip\":\"10.90.2.1\",\"dip\":\"10.90.2.2\",\"http\":{\"host\":\"www.trace.example.com\",\"path\":\"/a?b=1\"}}"), 200);
    p = jp(r.root, "packets.0");
    CHECK(has_cand(p, 0, 4, "info") && has_cand(p, 0, 2, "acl"));
    CHECK_EQ(jint(p, "users.0.winner.id"), 2);
    CHECK(jint(p, "parse.payload_len") > 40);
    rfree(&r);
    /* 每包 ACL（TCP 标志条件）与丢弃动作 */
    CHECK_EQ(req(&r, "POST", "/api/v1/trace", ADM,
                 "{\"sip\":\"10.90.3.1\",\"dip\":\"10.90.3.2\",\"dport\":81,\"tcp_flags\":\"S\"}"), 200);
    p = jp(r.root, "packets.0");
    CHECK(has_cand(p, 0, 6, "acl_wide"));
    CHECK_STR(jstr(p, "users.0.result"), "drop_rule");
    CHECK_STR(jstr(p, "users.0.verdict"), "drop");
    CHECK(jp(p, "users.0.output") == NULL);
    CHECK_EQ(jint(p, "parse.tcp_flags"), 2);
    rfree(&r);
    /* VXLAN：按内层匹配 */
    CHECK_EQ(req(&r, "POST", "/api/v1/trace", ADM,
                 "{\"sip\":\"10.90.0.1\",\"dip\":\"10.90.0.2\",\"sport\":1000,\"dport\":80,\"vlan\":[7],"
                 "\"vxlan\":{\"vni\":99,\"sip\":\"192.0.2.10\",\"dip\":\"192.0.2.20\",\"vlan\":[100,200]}}"), 200);
    p = jp(r.root, "packets.0");
    CHECK_EQ(jint(p, "parse.tunnel_depth"), 1);
    CHECK_STR(jstr(p, "parse.match_layer"), "inner");
    CHECK_STR(jstr(p, "parse.match.sip"), "10.90.0.1");
    CHECK_EQ(jint(p, "parse.vlans.0"), 100);
    CHECK_EQ(jlen(p, "parse.vlans"), 3);
    CHECK_STR(jstr(p, "parse.layers.4.type"), "udp");
    CHECK_STR(jstr(p, "parse.layers.5.type"), "vxlan");
    CHECK_EQ(jint(p, "users.0.winner.id"), 1);
    rfree(&r);
    /* 十六进制整帧（ARP）：不是 IP，没有流，两个用户都没命中 */
    {
        struct pb b;
        char *hx, body[512];
        pb_init(&b);
        pb_eth(&b, 0x0806);
        pb_zeros(&b, 28);
        pb_finish(&b);
        hx = malloc(2 * b.n + 1);
        for (uint32_t i = 0; i < b.n; i++)
            sprintf(hx + 2 * i, "%02x", b.b[i]);
        snprintf(body, sizeof(body), "{\"hex\":\"%s\",\"in_port\":\"in0\"}", hx);
        free(hx);
        CHECK_EQ(req(&r, "POST", "/api/v1/trace", ADM, body), 200);
        p = jp(r.root, "packets.0");
        CHECK_EQ(jint(p, "len"), 42);
        CHECK_STR(jstr(p, "flow.state"), "none");
        CHECK(jp(p, "parse.match") && jp(p, "parse.match")->type == DF_JNULL);
        CHECK_STR(jstr(p, "users.0.result"), "no_match");
        CHECK(jp(p, "users.0.winner") && jp(p, "users.0.winner")->type == DF_JNULL);
        rfree(&r);
    }
    /* 默认动作、禁用的用户 */
    EXPECT(200, "PUT", "/api/v1/users/0/config", T0, "{\"default_action\":{\"port\":\"out2\"}}");
    EXPECT(200, "PUT", "/api/v1/users/1/config", T1, "{\"enabled\":false}");
    CHECK_EQ(req(&r, "POST", "/api/v1/trace", ADM, "{\"sip\":\"10.91.0.1\",\"dip\":\"10.91.0.2\",\"proto\":\"udp\",\"dport\":53}"), 200);
    p = jp(r.root, "packets.0");
    CHECK_STR(jstr(p, "parse.layers.2.type"), "udp");
    CHECK_STR(jstr(p, "users.0.result"), "forward");
    CHECK_EQ(jbool(p, "users.0.default_action"), 1);
    CHECK_STR(jstr(p, "users.0.output.port"), "out2");
    CHECK_STR(jstr(p, "users.1.result"), "disabled");
    rfree(&r);
    EXPECT(200, "PUT", "/api/v1/users/1/config", T1, "{\"enabled\":true}");

    /* 用户视角：只看到自己 */
    CHECK_EQ(req(&r, "POST", "/api/v1/users/alice/trace", T0,
                 "{\"sip\":\"10.90.0.1\",\"dip\":\"10.90.0.2\",\"sport\":1000,\"dport\":80}"), 200);
    CHECK_EQ(jint(r.root, "user"), 0);
    CHECK_EQ(jlen(r.root, "packets.0.users"), 1);
    CHECK_EQ(jint(r.root, "packets.0.users.0.index"), 0);
    CHECK_EQ(jlen(r.root, "packets.0.flow.after.users"), 1);
    rfree(&r);
    CHECK_EQ(req(&r, "POST", "/api/v1/users/1/trace", T1,
                 "{\"sip\":\"10.90.0.1\",\"dip\":\"10.90.0.2\",\"sport\":1000,\"dport\":80}"), 200);
    CHECK_EQ(jlen(r.root, "packets.0.users"), 1);
    CHECK_EQ(jint(r.root, "packets.0.users.0.index"), 1);
    CHECK(!has_cand(jp(r.root, "packets.0"), 0, 1, NULL));      /* 看不到用户 0 的规则 */
    CHECK_EQ(jint(r.root, "packets.0.users.0.winner.id"), 20);
    rfree(&r);
    EXPECT(403, "POST", "/api/v1/users/1/trace", T0, "{\"sip\":\"10.90.0.1\"}");
    EXPECT(403, "POST", "/api/v1/trace", T0, "{\"sip\":\"10.90.0.1\"}");
    EXPECT(405, "GET", "/api/v1/trace", ADM, NULL);

    /* 参数错误 */
    EXPECT(400, "POST", "/api/v1/trace", ADM, "");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "[]");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"packets\":[]}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"packets\":[{}],\"x\":1}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"bogus\":1}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"hex\":\"0g\"}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"hex\":\"\"}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"hex\":\"00\",\"sip\":\"1.2.3.4\"}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"sip\":\"10.0.0.1\",\"dip\":\"2001:db8::1\"}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"vlan\":[4096]}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"vlan\":[1,2,3,4]}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"payload\":\"abc\"}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"payload\":\"str:a\",\"http\":{\"host\":\"a\"}}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"http\":{\"path\":\"/\"}}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"http\":{\"host\":\"a b\"}}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"tls_split\":5}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"tls_sni\":\"a.com\",\"proto\":\"udp\"}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"in_port\":\"nope\"}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"tcp_flags\":\"SXA\"}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"sport\":70000}");
    EXPECT(400, "POST", "/api/v1/trace", ADM, "{\"vxlan\":{\"vni\":16777216}}");
    {
        /* 报文个数上限 16（TLS 分段算两个）；长度上限 9600 */
        struct df_jw w;
        char *hx = malloc(2 * 9601 + 1);
        df_jw_init(&w);
        df_jw_raw(&w, "{\"packets\":[", 12);
        for (int i = 0; i < 17; i++)
            df_jw_raw(&w, i ? ",{}" : "{}", i ? 3 : 2);
        df_jw_raw(&w, "]}", 2);
        EXPECT(400, "POST", "/api/v1/trace", ADM, w.buf);
        df_jw_free(&w);
        df_jw_init(&w);
        df_jw_raw(&w, "{\"packets\":[", 12);
        for (int i = 0; i < 8; i++)
            df_jw_raw(&w, i ? ",{\"tls_sni\":\"a.com\",\"tls_split\":true}" : "{\"tls_sni\":\"a.com\",\"tls_split\":true}",
                      i ? 37 : 36);
        df_jw_raw(&w, ",{}]}", 5);
        EXPECT(400, "POST", "/api/v1/trace", ADM, w.buf);
        df_jw_free(&w);
        memset(hx, 'a', 2 * 9601);
        hx[2 * 9601] = '\0';
        df_jw_init(&w);
        df_jw_obj(&w);
        df_jw_kstr(&w, "hex", hx);
        df_jw_obj_end(&w);
        EXPECT(400, "POST", "/api/v1/trace", ADM, w.buf);
        hx[2 * 9600] = '\0';
        df_jw_free(&w);
        df_jw_init(&w);
        df_jw_obj(&w);
        df_jw_kstr(&w, "hex", hx);
        df_jw_obj_end(&w);
        CHECK_EQ(req(&r, "POST", "/api/v1/trace", ADM, w.buf), 200);     /* 9600 字节可以 */
        CHECK_EQ(jint(r.root, "packets.0.len"), 9600);
        rfree(&r);
        df_jw_free(&w);
        free(hx);
        snprintf(big, sizeof(big), "{\"payload\":\"str:%09000d\"}", 0);     /* 载荷 9000 字节可以 */
        EXPECT(200, "POST", "/api/v1/trace", ADM, big);
        snprintf(big, sizeof(big), "{\"payload\":\"str:%09001d\"}", 0);
        EXPECT(400, "POST", "/api/v1/trace", ADM, big);
    }
    /* 探测 worker 不影响真实 worker 和共享统计 */
    CHECK_EQ(df_worker_stats(A.w[0])->rx_pkts, rx0);
    CHECK_EQ(df_flow_count(df_worker_flows(A.w[0])), flows0);
    df_worker_stats_flush(A.w[0]);
    CHECK_EQ(req(&r, "GET", "/api/v1/users/0/stats?ids=1,2,3", T0, NULL), 200);
    for (unsigned i = 0; i < jlen(r.root, "stats"); i++) {
        char k[32];
        snprintf(k, sizeof(k), "stats.%u.pkts", i);
        CHECK_EQ(jint(r.root, k), 0);
    }
    rfree(&r);
    EXPECT(200, "POST", "/api/v1/users/0/rollback", T0, NULL);
}

/* 新端点的鉴权矩阵：没有/错误 token 401；管理员都能访问；用户 token 只能访问自己的用户端点 */
/* 审查 F-06 / F-07：普通用户的 /status 不含整机信息；不存在的用户和无权访问的用户返回同样的 403 */
static void test_user_visibility(void)
{
    struct rsp r, r2;

    env_restart("");
    CHECK_EQ(req(&r, "GET", "/api/v1/status", T0, NULL), 200);
    CHECK(r.root && df_json_get(r.root, "version") != NULL);
    CHECK(r.root && df_json_get(r.root, "totals") == NULL);
    CHECK(r.root && df_json_get(r.root, "ports") == NULL);
    CHECK(r.root && df_json_get(r.root, "flows") == NULL);
    CHECK(r.root && df_json_get(r.root, "netflow") == NULL);
    {
        const struct df_jval *us = r.root ? df_json_get(r.root, "users") : NULL;
        CHECK(us && us->type == DF_JARR && us->n == 1);
    }
    rfree(&r);
    CHECK_EQ(req(&r, "GET", "/api/v1/status", ADM, NULL), 200);
    CHECK(r.root && df_json_get(r.root, "totals") != NULL);
    rfree(&r);

    CHECK_EQ(req(&r, "GET", "/api/v1/users/nobody", T0, NULL), 403);
    CHECK_EQ(req(&r2, "GET", "/api/v1/users/1", T0, NULL), 403);
    {
        const char *e1 = r.root ? df_json_str(r.root, "error", "") : "";
        const char *e2 = r2.root ? df_json_str(r2.root, "error", "") : "";
        /* 两种情况只有回显的用户名不同 */
        CHECK(strstr(e1, "token is not allowed to access user") != NULL);
        CHECK(strstr(e2, "token is not allowed to access user") != NULL);
    }
    rfree(&r);
    rfree(&r2);
}

static void test_auth_matrix(void)
{
    static const struct {
        const char *m, *url, *body;
        int admin_only;
        int ok;                       /* 有权限时期望的状态码 */
    } eps[] = {
        {"PUT", "/api/v1/users/0/rules/1", "{\"type\":\"mask\",\"dport\":1,\"action\":{\"port\":\"out1\"}}", 0, 404},
        {"PUT", "/api/v1/users/0/rules", "[{\"id\":1,\"type\":\"mask\",\"dport\":1,\"action\":{\"port\":\"out1\"}}]", 0, 404},
        {"GET", "/api/v1/users/0/export", NULL, 0, 200},
        {"POST", "/api/v1/users/0/trace", "{\"sip\":\"10.1.1.1\",\"dip\":\"10.1.1.2\"}", 0, 200},
        {"POST", "/api/v1/trace", "{\"sip\":\"10.1.1.1\",\"dip\":\"10.1.1.2\"}", 1, 200},
        {"GET", "/api/v1/flows?top=1", NULL, 1, 200},
        {"GET", "/api/v1/system/netflow", NULL, 1, 200},
        {"PUT", "/api/v1/system/netflow", "{\"template_interval\":61}", 1, 200},
    };

    env_restart("");
    A.worker_poll = drive_workers;
    for (size_t i = 0; i < DF_ARRAY_SIZE(eps); i++) {
        struct df_http_req rq;
        struct df_http_resp rs;

        /* 导出是流式响应：直接调 df_api_handle 再结束流 */
        if (eps[i].body == NULL && strstr(eps[i].url, "/export")) {
            static const char *const toks[] = {NULL, "bad-token", ADM, T0, T1};
            static const int want[] = {401, 401, 200, 200, 403};
            for (unsigned k = 0; k < 5; k++) {
                memset(&rq, 0, sizeof(rq));
                strcpy(rq.method, "GET");
                snprintf(rq.path, sizeof(rq.path), "%s", eps[i].url);
                if (toks[k])
                    snprintf(rq.auth, sizeof(rq.auth), "Bearer %s", toks[k]);
                df_jw_init(&rs.body);
                df_api_handle(&A, &rq, &rs);
                CHECK_EQ(rs.status, want[k]);
                if (rs.stream)
                    rs.stream_done(rs.stream_ctx, 0);
                df_jw_free(&rs.body);
            }
            continue;
        }
        EXPECT(401, eps[i].m, eps[i].url, NULL, eps[i].body);
        EXPECT(401, eps[i].m, eps[i].url, "bad-token", eps[i].body);
        EXPECT(eps[i].ok, eps[i].m, eps[i].url, ADM, eps[i].body);
        EXPECT(eps[i].admin_only ? 403 : eps[i].ok, eps[i].m, eps[i].url, T0, eps[i].body);
        EXPECT(403, eps[i].m, eps[i].url, T1, eps[i].body);
    }
    A.worker_poll = NULL;
}

static void test_no_persist(void)
{
    env_restart("");
    EXPECT(400, "POST", "/api/v1/snapshot", ADM, NULL);
    EXPECT(200, "POST", "/api/v1/users/0/rules?commit=1", T0, R_MASK2);
    EXPECT(200, "GET", "/api/v1/users/0/rules/2", T0, NULL);
    env_restart("");
    EXPECT(404, "GET", "/api/v1/users/0/rules/2", T0, NULL);
    {
        struct rsp r;
        req(&r, "GET", "/api/v1/status", ADM, NULL);
        CHECK_EQ(jbool(r.root, "persistent"), 0);
        rfree(&r);
    }
}

/* ---------------- 用例：经过套接字的 df_api_poll ---------------- */

struct cli {
    uint16_t port;
    char     resp[8192];
    size_t   n;
};

static void *cli_main(void *arg)
{
    struct cli *c = arg;
    struct sockaddr_in sa;
    const char *rq = "GET /api/v1/users/alice HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " T0 "\r\n\r\n";
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    ssize_t r;

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(c->port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd < 0 || connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 ||
        write(fd, rq, strlen(rq)) != (ssize_t)strlen(rq)) {
        if (fd >= 0)
            close(fd);
        return NULL;
    }
    while (c->n < sizeof(c->resp) - 1 && (r = read(fd, c->resp + c->n, sizeof(c->resp) - 1 - c->n)) > 0)
        c->n += (size_t)r;
    c->resp[c->n] = '\0';
    close(fd);
    return NULL;
}

static void test_poll_socket(void)
{
    struct df_err e = {{0}};
    struct cli c;
    pthread_t th;
    char addr[32];
    int handled = 0;

    memset(&c, 0, sizeof(c));
    for (int i = 0; i < 50 && A.http == NULL; i++) {
        c.port = (uint16_t)(30000 + (getpid() + i * 7) % 20000);
        snprintf(addr, sizeof(addr), "127.0.0.1:%u", c.port);
        A.http = df_http_listen(addr, 1 << 20, &e);
    }
    CHECK(A.http != NULL);
    if (A.http == NULL)
        return;
    CHECK_EQ(pthread_create(&th, NULL, cli_main, &c), 0);
    for (int i = 0; i < 100 && !handled; i++)
        handled = df_api_poll(&A, 50) == 1;
    pthread_join(th, NULL);
    CHECK(handled);
    CHECK(strncmp(c.resp, "HTTP/1.1 200 OK\r\n", 17) == 0);
    CHECK(strstr(c.resp, "Content-Type: application/json") != NULL);
    CHECK(strstr(c.resp, "\"name\":\"alice\"") != NULL);
    df_http_close(A.http);
    A.http = NULL;
}

int main(int argc, char **argv)
{
    static const struct t_case tc[] = {
        {"auth", test_auth},
        {"errors", test_errors},
        {"batch_add", test_batch_add},
        {"query_list", test_query_list},
        {"delete", test_delete},
        {"prio", test_prio},
        {"commit_rollback", test_commit_rollback},
        {"encap_config", test_encap_config},
        {"stats", test_stats},
        {"dynamic", test_dynamic},
        {"status", test_status},
        {"replace", test_replace},
        {"journal_unit", test_journal_unit},
        {"journal_format", test_journal_format},
        {"persist_full", test_persist_full},
        {"persist_basic", test_persist_basic},
        {"persist_replace", test_persist_replace},
        {"export", test_export},
        {"netflow", test_netflow},
        {"flows", test_flows},
        {"trace", test_trace},
        {"auth_matrix", test_auth_matrix},
        {"user_visibility", test_user_visibility},
        {"no_persist", test_no_persist},
        {"poll_socket", test_poll_socket},
    };
    char base[300];
    const char *slash = strrchr(argv[0], '/');
    int rc;

    (void)argc;
    if (slash)
        snprintf(base, sizeof(base), "%.*s", (int)(slash - argv[0]), argv[0]);
    else
        snprintf(base, sizeof(base), ".");
    snprintf(JDIR, sizeof(JDIR), "%s/jr-test-%d", base, (int)getpid());
    snprintf(JDIR2, sizeof(JDIR2), "%s/jr-test2-%d", base, (int)getpid());
    snprintf(JDIR3, sizeof(JDIR3), "%s/jr-test3-%d", base, (int)getpid());
    df_log_level = getenv("DF_TEST_VERBOSE") ? DF_LOG_DEBUG : DF_LOG_ERR;
    if (test_eal_init(argv[0], NULL) < 0)
        return 1;
    MP = rte_pktmbuf_pool_create("tapi", 4095, 256, (uint16_t)df_mbuf_priv_size(), 2048 + 128, SOCKET_ID_ANY);
    if (MP == NULL)
        return 1;
    rm_dir(JDIR);
    rm_dir(JDIR2);
    rm_dir(JDIR3);
    if (env_up(JDIR) < 0)
        return 1;
    rc = t_run(tc, DF_ARRAY_SIZE(tc));
    env_down();
    if (getenv("DF_TEST_KEEP") == NULL) {     /* 调试时保留日志目录 */
        rm_dir(JDIR);
        rm_dir(JDIR2);
        rm_dir(JDIR3);
    }
    return rc;
}
