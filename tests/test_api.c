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

int t_fail;
int t_checks;

#define ADM "tok-admin"
#define T0  "tok-alice"
#define T1  "tok-bob"

static struct df_app A;
static struct rte_mempool *MP;
static uint32_t NOW = 100;
static char JDIR[400], JDIR2[400];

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
    sc.nworkers = 1;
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
    if (df_api_init(&A, &e) < 0) {
        fprintf(stderr, "df_api_init: %s\n", e.msg);
        return -1;
    }
    return 0;
}

static void env_down(void)
{
    df_api_close(&A);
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
    EXPECT(405, "PUT", "/api/v1/users/0/rules", ADM, "{}");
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
    unsigned ops[8];           /* add del prio commit rollback encap config 其他 */
    int      proto_normalized;
    int      encap_e1;
};

static void jstat_cb(const struct df_jval *v, void *ctx)
{
    static const char *const names[] = {"add", "del", "prio", "commit", "rollback", "encap", "config"};
    struct jstat *s = ctx;
    const char *op = df_json_str(v, "op", "");
    unsigned k = 7;

    for (unsigned i = 0; i < 7; i++)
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
    CHECK_EQ(s.ops[7], 0);
    memset(&s, 0, sizeof(s));
    snprintf(path, sizeof(path), "%s/user1.journal", JDIR);
    CHECK(scan_journal(path, jstat_cb, &s) > 5);
    CHECK(s.encap_e1);
    CHECK_EQ(s.ops[5], 2);
    CHECK_EQ(s.ops[6], 3);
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
        {"journal_unit", test_journal_unit},
        {"journal_format", test_journal_format},
        {"persist_full", test_persist_full},
        {"persist_basic", test_persist_basic},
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
    df_log_level = getenv("DF_TEST_VERBOSE") ? DF_LOG_DEBUG : DF_LOG_ERR;
    if (test_eal_init(argv[0], NULL) < 0)
        return 1;
    MP = rte_pktmbuf_pool_create("tapi", 4095, 256, (uint16_t)df_mbuf_priv_size(), 2048 + 128, SOCKET_ID_ANY);
    if (MP == NULL)
        return 1;
    rm_dir(JDIR);
    rm_dir(JDIR2);
    if (env_up(JDIR) < 0)
        return 1;
    rc = t_run(tc, DF_ARRAY_SIZE(tc));
    env_down();
    if (getenv("DF_TEST_KEEP") == NULL) {     /* 调试时保留日志目录 */
        rm_dir(JDIR);
        rm_dir(JDIR2);
    }
    return rc;
}
