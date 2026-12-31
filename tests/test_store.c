/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * 规则库测试：原地修改（df_store_replace）的各种情况、提交/回滚/删除与修改的组合、
 * 计数与下标槽位不变式（随机操作序列对照影子模型）、精确规则与 ACL 结果缓存分开失效、
 * 规则下标复用后命中统计不串号。报文经过真实 worker，截获输出检查生效情况。
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_rcu_qsbr.h>

#include "common/df_json.h"
#include "ctrl/df_rulejson.h"
#include "ctrl/df_store.h"
#include "dp/df_worker.h"
#include "pktbuild.h"
#include "rule/df_exact.h"
#include "rule/df_kw.h"
#include "test_env.h"
#include "test_main.h"

int t_fail;
int t_checks;

static struct df_shared SH;
static struct df_store *ST;
static struct df_worker *W;
static struct rte_mempool *MP;
static uint32_t NOW = 100;

struct cap {
    uint16_t port;
    uint16_t len;
};
static struct cap CAP[64];
static unsigned NCAP;

static uint16_t tx_capture(void *ctx, uint16_t port, struct rte_mbuf **m, uint16_t n)
{
    (void)ctx;
    for (uint16_t i = 0; i < n; i++) {
        if (NCAP < DF_ARRAY_SIZE(CAP)) {
            CAP[NCAP].port = port;
            CAP[NCAP].len = (uint16_t)rte_pktmbuf_pkt_len(m[i]);
            NCAP++;
        }
        rte_pktmbuf_free(m[i]);
    }
    return n;
}

static int nm_port(void *c, const char *n)
{
    (void)c;
    for (unsigned i = 0; i < SH.nports; i++)
        if (strcmp(SH.port_name[i], n) == 0)
            return (int)i;
    return -1;
}

static const struct df_names NM = {NULL, nm_port, NULL, NULL, NULL, NULL, NULL};

static int parse_rule(const char *json, struct df_rule_in *r)
{
    char err[128];
    struct df_err e = {{0}};
    struct df_jdoc *d = df_json_parse(json, strlen(json), err, sizeof(err));
    int rc;

    if (d == NULL) {
        fprintf(stderr, "  bad json: %s\n", err);
        return -1;
    }
    rc = df_rule_from_json(df_json_root(d), 0, &NM, r, &e);
    df_json_free(d);
    if (rc < 0)
        fprintf(stderr, "  rule parse: %s\n", e.msg);
    return rc;
}

static int QUIET;   /* 随机测试里预期会失败的操作不打印 */

static int add(unsigned u, const char *json)
{
    struct df_rule_in r;
    struct df_err e = {{0}};
    int rc;

    if (parse_rule(json, &r) < 0)
        return -1;
    rc = df_store_add(ST, u, &r, &e);
    if (rc < 0 && !(QUIET && rc == -EEXIST))
        fprintf(stderr, "  add: %s\n", e.msg);
    return rc;
}

/* 返回 df_store_replace 的结果；*imm 为是否立即生效 */
static int repl(unsigned u, const char *json, int *imm)
{
    struct df_rule_in r;
    struct df_err e = {{0}};
    int rc, dummy;

    if (parse_rule(json, &r) < 0)
        return -1;
    rc = df_store_replace(ST, u, &r, imm ? imm : &dummy, &e);
    if (rc < 0 && rc != -EEXIST && rc != -EBUSY && rc != -ENOENT && rc != -EINVAL)
        fprintf(stderr, "  replace: %s\n", e.msg);
    return rc;
}

static int commit(unsigned u)
{
    struct df_err e = {{0}};
    int rc = df_store_commit(ST, u, &e);
    if (rc < 0)
        fprintf(stderr, "  commit: %s\n", e.msg);
    return rc;
}

static uint8_t state_of(unsigned u, uint32_t id)
{
    uint8_t st = 0;
    if (df_store_get(ST, u, id, NULL, &st) < 0)
        return DF_RS_FREE;
    return st;
}

#define IP4(a, b, c, d) (((uint32_t)(a) << 24) | ((b) << 16) | ((c) << 8) | (d))

static void tcp_pkt(struct pb *p, uint32_t sip, uint32_t dip, uint16_t sp, uint16_t dp, const char *payload)
{
    pb_init(p);
    pb_eth(p, 0x0800);
    pb_ipv4(p, 6, sip, dip);
    pb_tcp(p, sp, dp, 0x18, 0);
    if (payload)
        pb_payload(p, payload);
    pb_finish(p);
}

/* 送一个报文，返回输出端口（没有输出返回 -1） */
static int send(uint32_t sip, uint32_t dip, uint16_t sp, uint16_t dp, const char *payload)
{
    struct pb p;
    struct rte_mbuf *m = rte_pktmbuf_alloc(MP);
    struct df_mbuf_priv *pv = rte_mbuf_to_priv(m);

    tcp_pkt(&p, sip, dip, sp, dp, payload);
    pv->magic = 0;
    memcpy(rte_pktmbuf_append(m, (uint16_t)p.n), p.b, p.n);
    NCAP = 0;
    df_worker_set_time(W, NOW);
    df_worker_process(W, &m, 1, 0);
    return NCAP == 1 ? CAP[0].port : NCAP == 0 ? -1 : 100 + (int)NCAP;
}

static int setup(void)
{
    struct df_err e = {{0}};
    struct df_store_cfg sc;
    struct df_worker_cfg wc;
    size_t qsz = rte_rcu_qsbr_get_memsize(4);

    MP = rte_pktmbuf_pool_create("tstore", 4095, 128, (uint16_t)df_mbuf_priv_size(), 2048 + 128,
                                 SOCKET_ID_ANY);
    if (MP == NULL)
        return -1;
    memset(&SH, 0, sizeof(SH));
    SH.nports = 3;
    strcpy(SH.port_name[0], "p0");
    strcpy(SH.port_name[1], "p1");
    strcpy(SH.port_name[2], "p2");
    SH.port_up[0] = SH.port_up[1] = SH.port_up[2] = 1;
    SH.match_inner = 1;
    SH.tcp_timeout = 300;
    SH.tcp_close_timeout = 10;
    SH.udp_timeout = 60;
    SH.dyn_default_timeout = 300;
    SH.info_max_pkts = 4;
    SH.stats_all_hits = 0;
    SH.nworkers = 1;
    SH.qs = rte_zmalloc(NULL, qsz, 64);
    rte_rcu_qsbr_init(SH.qs, 4);
    SH.exact = df_exact_create("tsx", 2000, 2000, SH.qs, SOCKET_ID_ANY, &e);
    if (SH.exact == NULL)
        return -1;
    memset(&sc, 0, sizeof(sc));
    sc.nusers = 2;
    sc.lim = (struct df_store_limits){1000, 1000, 400, 100, 100, 100, 100, 40};
    sc.nworkers = 1;
    sc.kw_engine = DF_KWE_AUTO;
    sc.socket = SOCKET_ID_ANY;
    ST = df_store_create(&SH, &sc, &e);
    if (ST == NULL) {
        fprintf(stderr, "store: %s\n", e.msg);
        return -1;
    }
    memset(&wc, 0, sizeof(wc));
    wc.socket = SOCKET_ID_ANY;
    wc.flow_capacity = 4096;
    wc.mp = MP;
    wc.reasm_bufs = 4;
    wc.tx_fn = tx_capture;
    wc.manual_time = 1;
    W = df_worker_create(&SH, &wc, &e);
    if (W == NULL) {
        fprintf(stderr, "worker: %s\n", e.msg);
        return -1;
    }
    return 0;
}

/* ---------------- 精确规则 ---------------- */

static void test_exact_replace(void)
{
    struct df_rule_in r;
    struct df_key5 k;
    int imm = 0;
    uint32_t gen0, xgen0, ridx;

    gen0 = SH.u[0].gen;
    xgen0 = SH.u[0].xgen;
    CHECK_EQ(add(0, "{\"id\":1,\"type\":\"exact\",\"prio\":10,\"sip\":\"10.0.0.1\",\"dip\":\"10.0.0.2\","
                    "\"sport\":1000,\"dport\":80,\"proto\":6,\"action\":{\"port\":\"p1\"}}"), 0);
    CHECK_EQ(SH.u[0].gen, gen0);              /* 增加精确规则不影响 ACL 结果缓存 */
    CHECK(SH.u[0].xgen != xgen0);
    CHECK_EQ(send(IP4(10, 0, 0, 1), IP4(10, 0, 0, 2), 1000, 80, "a"), 1);

    /* 同一五元组改动作：立即生效 */
    CHECK_EQ(repl(0, "{\"id\":1,\"type\":\"exact\",\"prio\":10,\"sip\":\"10.0.0.1\",\"dip\":\"10.0.0.2\","
                     "\"sport\":1000,\"dport\":80,\"proto\":6,\"action\":{\"port\":\"p2\"}}", &imm), 0);
    CHECK_EQ(imm, 1);
    CHECK_EQ(send(IP4(10, 0, 0, 1), IP4(10, 0, 0, 2), 1000, 80, "a"), 2);
    CHECK_EQ(state_of(0, 1), DF_RS_LIVE);

    /* 改五元组：旧的不再命中，新的命中；下标不变 */
    ridx = df_store_ridx(ST, 0, 1);
    CHECK_EQ(repl(0, "{\"id\":1,\"type\":\"exact\",\"prio\":10,\"sip\":\"10.0.0.1\",\"dip\":\"10.0.0.3\","
                     "\"sport\":1000,\"dport\":80,\"proto\":6,\"bidir\":true,\"action\":{\"port\":\"p2\"}}", &imm), 0);
    CHECK_EQ(df_store_ridx(ST, 0, 1), ridx);
    CHECK_EQ(send(IP4(10, 0, 0, 1), IP4(10, 0, 0, 2), 1000, 80, "a"), -1);
    CHECK_EQ(send(IP4(10, 0, 0, 1), IP4(10, 0, 0, 3), 1000, 80, "a"), 2);
    CHECK_EQ(send(IP4(10, 0, 0, 3), IP4(10, 0, 0, 1), 80, 1000, "a"), 2);   /* bidir */
    memset(&k, 0, sizeof(k));
    k.family = DF_AF_V4;
    k.proto = 6;
    k.sport = 1000;
    k.dport = 80;
    df_wr32(k.sip, IP4(10, 0, 0, 1));
    df_wr32(k.dip, IP4(10, 0, 0, 2));
    CHECK_EQ(df_exact_get(SH.exact, &k, 0), 0);
    CHECK_EQ(df_store_count(ST, 0, DF_RT_EXACT), 1);

    /* 冲突：新五元组被别的规则占用 */
    CHECK_EQ(add(0, "{\"id\":2,\"type\":\"exact\",\"sip\":\"10.0.0.9\",\"dip\":\"10.0.0.8\","
                    "\"sport\":1,\"dport\":2,\"proto\":6,\"action\":{\"port\":\"p1\"}}"), 0);
    CHECK_EQ(repl(0, "{\"id\":1,\"type\":\"exact\",\"sip\":\"10.0.0.8\",\"dip\":\"10.0.0.9\",\"sport\":2,"
                     "\"dport\":1,\"proto\":6,\"bidir\":true,\"action\":{\"port\":\"p1\"}}", NULL), -EEXIST);
    CHECK_EQ(send(IP4(10, 0, 0, 1), IP4(10, 0, 0, 3), 1000, 80, "a"), 2);   /* 冲突时不变 */

    /* 改地址族 */
    CHECK_EQ(repl(0, "{\"id\":2,\"type\":\"exact\",\"sip\":\"2001::1\",\"dip\":\"2001::2\","
                     "\"sport\":1,\"dport\":2,\"proto\":6,\"action\":{\"port\":\"p1\"}}", &imm), 0);
    CHECK_EQ(df_store_get(ST, 0, 2, &r, NULL), 0);
    CHECK_EQ(r.u.x.family, DF_AF_V6);
    CHECK_EQ(df_store_count(ST, 0, DF_RT_EXACT), 2);

    /* 错误 */
    CHECK_EQ(repl(0, "{\"id\":99,\"type\":\"exact\",\"sip\":\"1.1.1.1\",\"dip\":\"1.1.1.2\",\"sport\":1,"
                     "\"dport\":2,\"proto\":6,\"action\":{\"port\":\"p1\"}}", NULL), -ENOENT);
    CHECK_EQ(repl(0, "{\"id\":1,\"type\":\"mask\",\"dport\":80,\"action\":{\"port\":\"p1\"}}", NULL), -EINVAL);
}

/* ---------------- 带掩码规则 ---------------- */

static void test_mask_replace(void)
{
    struct df_rule_in r;
    uint32_t c, ia, ib, n;
    uint8_t st;
    int imm = 0, seen_old = 0, seen_new = 0;

    CHECK_EQ(add(0, "{\"id\":10,\"type\":\"mask\",\"prio\":50,\"dport\":8080,\"action\":{\"port\":\"p1\"}}"), 0);
    CHECK_EQ(commit(0), 0);
    CHECK_EQ(send(IP4(10, 1, 0, 1), IP4(10, 1, 0, 2), 2000, 8080, "x"), 1);

    /* 匹配条件不变、只改动作：立即生效，不需要提交 */
    CHECK_EQ(repl(0, "{\"id\":10,\"type\":\"mask\",\"prio\":50,\"dport\":8080,\"action\":{\"port\":\"p2\"}}", &imm), 0);
    CHECK_EQ(imm, 1);
    CHECK_EQ(df_store_pending(ST, 0), 0);
    CHECK_EQ(send(IP4(10, 1, 0, 1), IP4(10, 1, 0, 2), 2000, 8080, "x"), 2);

    /* 改匹配条件：暂存；提交前旧版本继续生效 */
    c = df_store_count(ST, 0, DF_RT_MASK);
    CHECK_EQ(repl(0, "{\"id\":10,\"type\":\"mask\",\"prio\":50,\"dport\":9090,\"action\":{\"port\":\"p1\"}}", &imm), 0);
    CHECK_EQ(imm, 0);
    CHECK_EQ(df_store_pending(ST, 0), 1);
    CHECK_EQ(df_store_count(ST, 0, DF_RT_MASK), c);           /* 同一条规则只计一次 */
    CHECK_EQ(state_of(0, 10), DF_RS_UPD);
    CHECK_EQ(df_store_get(ST, 0, 10, &r, NULL), 0);
    CHECK_EQ(r.u.m.dport_lo, 9090);                           /* 查询返回新版本 */
    CHECK_EQ(send(IP4(10, 1, 0, 1), IP4(10, 1, 0, 2), 2000, 8080, "x"), 2);
    CHECK_EQ(send(IP4(10, 1, 0, 3), IP4(10, 1, 0, 2), 2001, 9090, "x"), -1);

    /* 两种遍历 */
    n = 0;
    for (uint32_t cur = 0; df_store_next(ST, 0, &cur, DF_RT_MASK, &r, &st);)
        if (r.rule_id == 10) {
            n++;
            seen_new += st == DF_RS_UPD && r.u.m.dport_lo == 9090;
        }
    CHECK_EQ(n, 1);
    CHECK_EQ(seen_new, 1);
    n = 0;
    for (uint32_t cur = 0; df_store_next_published(ST, 0, &cur, DF_RT_MASK, &r, &st);)
        if (r.rule_id == 10) {
            n++;
            seen_old += r.u.m.dport_lo == 8080;
        }
    CHECK_EQ(n, 1);
    CHECK_EQ(seen_old, 1);

    /* 命中统计：旧版本的命中在提交后转到新版本 */
    df_worker_stats_flush(W);
    ia = df_ridx_local(df_store_ridx(ST, 0, 10));             /* 新版本 */
    CHECK_EQ(SH.u[0].cnt[ia].pkts, 0);
    CHECK_EQ(commit(0), 0);
    ib = df_ridx_local(df_store_ridx(ST, 0, 10));
    CHECK_EQ(ib, ia);
    CHECK_EQ(SH.u[0].cnt[ib].pkts, 3);                        /* 旧版本命中过 3 个报文 */
    CHECK_EQ(state_of(0, 10), DF_RS_LIVE);
    CHECK_EQ(df_store_pending(ST, 0), 0);
    CHECK_EQ(df_store_count(ST, 0, DF_RT_MASK), c);
    CHECK_EQ(send(IP4(10, 1, 0, 4), IP4(10, 1, 0, 2), 2002, 8080, "x"), -1);
    CHECK_EQ(send(IP4(10, 1, 0, 5), IP4(10, 1, 0, 2), 2003, 9090, "x"), 1);
}

static void test_replace_rollback_delete(void)
{
    struct df_err e;
    uint32_t c = df_store_count(ST, 0, DF_RT_MASK), fr = df_store_slots_free(ST, 0);

    /* 暂存修改后回滚：旧版本恢复 */
    CHECK_EQ(repl(0, "{\"id\":10,\"type\":\"mask\",\"prio\":50,\"dport\":7070,\"action\":{\"port\":\"p2\"}}", NULL), 0);
    CHECK_EQ(df_store_rollback(ST, 0), 0);
    CHECK_EQ(state_of(0, 10), DF_RS_LIVE);
    CHECK_EQ(df_store_count(ST, 0, DF_RT_MASK), c);
    CHECK_EQ(df_store_slots_free(ST, 0), fr);
    CHECK_EQ(send(IP4(10, 2, 0, 1), IP4(10, 2, 0, 2), 3000, 9090, "x"), 1);

    /* 连续修改两次再提交：只有最后一次生效 */
    CHECK_EQ(repl(0, "{\"id\":10,\"type\":\"mask\",\"prio\":50,\"dport\":7070,\"action\":{\"port\":\"p2\"}}", NULL), 0);
    CHECK_EQ(repl(0, "{\"id\":10,\"type\":\"mask\",\"prio\":50,\"dport\":6060,\"action\":{\"port\":\"p2\"}}", NULL), 0);
    CHECK_EQ(df_store_pending(ST, 0), 1);
    CHECK_EQ(commit(0), 0);
    CHECK_EQ(send(IP4(10, 2, 0, 3), IP4(10, 2, 0, 2), 3001, 7070, "x"), -1);
    CHECK_EQ(send(IP4(10, 2, 0, 4), IP4(10, 2, 0, 2), 3002, 6060, "x"), 2);
    CHECK_EQ(df_store_slots_free(ST, 0), fr);

    /* 暂存修改后删除：变成普通的暂存删除，提交后规则消失 */
    CHECK_EQ(repl(0, "{\"id\":10,\"type\":\"mask\",\"prio\":50,\"dport\":5050,\"action\":{\"port\":\"p2\"}}", NULL), 0);
    CHECK_EQ(df_store_del(ST, 0, 10, &e), 0);
    CHECK_EQ(state_of(0, 10), DF_RS_DEL);
    CHECK_EQ(repl(0, "{\"id\":10,\"type\":\"mask\",\"dport\":1,\"action\":{\"port\":\"p2\"}}", NULL), -EBUSY);
    CHECK_EQ(send(IP4(10, 2, 0, 5), IP4(10, 2, 0, 2), 3003, 6060, "x"), 2);   /* 提交前仍生效 */
    CHECK_EQ(commit(0), 0);
    CHECK_EQ(state_of(0, 10), DF_RS_FREE);
    CHECK_EQ(df_store_count(ST, 0, DF_RT_MASK), c - 1);
    CHECK_EQ(send(IP4(10, 2, 0, 6), IP4(10, 2, 0, 2), 3004, 6060, "x"), -1);
    CHECK_EQ(df_store_slots_free(ST, 0), fr + 1);

    /* 修改一条还没提交的新增规则：仍是暂存新增 */
    CHECK_EQ(add(0, "{\"id\":11,\"type\":\"mask\",\"dport\":4040,\"action\":{\"port\":\"p1\"}}"), 0);
    CHECK_EQ(repl(0, "{\"id\":11,\"type\":\"mask\",\"dport\":4141,\"action\":{\"port\":\"p1\"}}", NULL), 0);
    CHECK_EQ(state_of(0, 11), DF_RS_ADD);
    CHECK_EQ(df_store_pending(ST, 0), 1);
    CHECK_EQ(df_store_count(ST, 0, DF_RT_MASK), c);
    CHECK_EQ(commit(0), 0);
    CHECK_EQ(send(IP4(10, 2, 0, 7), IP4(10, 2, 0, 2), 3005, 4141, "x"), 1);
    CHECK_EQ(send(IP4(10, 2, 0, 8), IP4(10, 2, 0, 2), 3006, 4040, "x"), -1);
}

/* 有暂存修改时调整优先级：正在生效的旧版本立即用新优先级，提交后新版本也是这个优先级 */
static void test_prio_with_pending_update(void)
{
    struct df_err e;
    struct df_rule_in r;
    uint32_t id = 20, pr = 5;

    CHECK_EQ(add(1, "{\"id\":20,\"type\":\"mask\",\"prio\":500,\"dport\":5555,\"action\":{\"port\":\"p1\"}}"), 0);
    CHECK_EQ(add(1, "{\"id\":21,\"type\":\"mask\",\"prio\":100,\"dport\":\"5000-6000\",\"action\":{\"port\":\"p2\"}}"), 0);
    CHECK_EQ(commit(1), 0);
    CHECK_EQ(send(IP4(10, 3, 0, 1), IP4(10, 3, 0, 2), 4000, 5555, "x"), 2);   /* 21 优先 */
    CHECK_EQ(repl(1, "{\"id\":20,\"type\":\"mask\",\"prio\":500,\"dport\":\"5555-5556\",\"action\":{\"port\":\"p1\"}}", NULL), 0);
    CHECK_EQ(df_store_prio_batch(ST, 1, &id, &pr, 1, &e), 0);
    CHECK_EQ(send(IP4(10, 3, 0, 3), IP4(10, 3, 0, 2), 4001, 5555, "x"), 1);   /* 旧版本已用新优先级 */
    CHECK_EQ(commit(1), 0);
    CHECK_EQ(df_store_get(ST, 1, 20, &r, NULL), 0);
    CHECK_EQ(r.prio, 5);
    CHECK_EQ(send(IP4(10, 3, 0, 4), IP4(10, 3, 0, 2), 4002, 5556, "x"), 1);
}

/* 关键字、组合规则（含条件原子）的修改 */
static void test_kw_combo_replace(void)
{
    uint32_t fr = df_store_slots_free(ST, 1);

    CHECK_EQ(add(1, "{\"id\":30,\"type\":\"keyword\",\"prio\":1,\"pattern\":\"str:OLDKEY\",\"action\":{\"port\":\"p1\"}}"), 0);
    CHECK_EQ(add(1, "{\"id\":31,\"type\":\"combo\",\"prio\":2,\"conds\":[{\"type\":\"keyword\",\"pattern\":\"str:CMB1\"},"
                    "{\"type\":\"mask\",\"dport\":7777}],\"action\":{\"port\":\"p2\"}}"), 0);
    CHECK_EQ(commit(1), 0);
    CHECK_EQ(df_store_slots_free(ST, 1), fr - 3);   /* 关键字 1 + 组合 1 + 原子 1 */
    CHECK_EQ(send(IP4(10, 4, 0, 1), IP4(10, 4, 0, 2), 1, 1, "..OLDKEY.."), 1);
    CHECK_EQ(send(IP4(10, 4, 0, 3), IP4(10, 4, 0, 2), 1, 7777, "..CMB1.."), 2);

    CHECK_EQ(repl(1, "{\"id\":30,\"type\":\"keyword\",\"prio\":1,\"pattern\":\"str:NEWKEY\",\"action\":{\"port\":\"p1\"}}", NULL), 0);
    CHECK_EQ(repl(1, "{\"id\":31,\"type\":\"combo\",\"prio\":2,\"any\":[[{\"type\":\"keyword\",\"pattern\":\"str:CMB2\"}],"
                     "[{\"type\":\"keyword\",\"pattern\":\"str:CMB3\"}]],\"action\":{\"port\":\"p2\"}}", NULL), 0);
    CHECK_EQ(send(IP4(10, 4, 0, 5), IP4(10, 4, 0, 2), 2, 2, "..OLDKEY.."), 1);    /* 提交前旧版本 */
    CHECK_EQ(send(IP4(10, 4, 0, 6), IP4(10, 4, 0, 2), 2, 2, "..NEWKEY.."), -1);
    CHECK_EQ(commit(1), 0);
    CHECK_EQ(send(IP4(10, 4, 0, 7), IP4(10, 4, 0, 2), 3, 3, "..OLDKEY.."), -1);
    CHECK_EQ(send(IP4(10, 4, 0, 8), IP4(10, 4, 0, 2), 3, 3, "..NEWKEY.."), 1);
    CHECK_EQ(send(IP4(10, 4, 0, 9), IP4(10, 4, 0, 2), 3, 3, "..CMB3.."), 2);
    CHECK_EQ(send(IP4(10, 4, 0, 10), IP4(10, 4, 0, 2), 3, 7777, "..CMB1.."), -1);
    CHECK_EQ(df_store_slots_free(ST, 1), fr - 4);   /* 关键字 1 + 组合 1 + 原子 2 */
}

/* 规则下标被新规则复用后，旧规则缓存在 worker 里的命中统计不能记到新规则上 */
static void test_stats_slot_reuse(void)
{
    struct df_err e;
    uint32_t ia, ib;

    CHECK_EQ(add(1, "{\"id\":40,\"type\":\"mask\",\"prio\":1,\"dport\":4444,\"action\":{\"port\":\"p1\"}}"), 0);
    CHECK_EQ(commit(1), 0);
    ia = df_ridx_local(df_store_ridx(ST, 1, 40));
    for (int i = 0; i < 3; i++)
        CHECK_EQ(send(IP4(10, 5, 0, (uint8_t)(1 + i)), IP4(10, 5, 0, 99), (uint16_t)(1 + i), 4444, "x"), 1);
    /* 不刷统计缓存：删除旧规则，新规则复用同一个下标 */
    CHECK_EQ(df_store_del(ST, 1, 40, &e), 0);
    CHECK_EQ(commit(1), 0);
    CHECK_EQ(add(1, "{\"id\":41,\"type\":\"mask\",\"prio\":1,\"dport\":4445,\"action\":{\"port\":\"p1\"}}"), 0);
    CHECK_EQ(commit(1), 0);
    ib = df_ridx_local(df_store_ridx(ST, 1, 41));
    CHECK_EQ(ib, ia);
    df_worker_stats_flush(W);
    CHECK_EQ(SH.u[1].cnt[ib].pkts, 0);
}

/* ---------------- 随机操作序列对照影子模型 ---------------- */

#define NID 60

struct mrule {
    int      exists;     /* 当前定义（含暂存）存在 */
    int      pub;        /* 已发布的版本存在 */
    uint8_t  type;
    uint16_t port;       /* 当前定义的匹配参数（dport 或五元组的 sport） */
    uint16_t pub_port;
    int      ncond;      /* 组合规则的原子数（非掩码条件） */
    int      pub_ncond;
};

static struct mrule MODEL[NID];
static uint64_t RS = 0x9e3779b97f4a7c15ull;
static uint32_t BASE_USED, BASE_CNT[DF_RT_NTYPES];   /* 随机测试开始前用户 0 已有的规则 */

static uint32_t rnd(uint32_t n)
{
    RS ^= RS << 13;
    RS ^= RS >> 7;
    RS ^= RS << 17;
    return (uint32_t)(RS % n);
}

static void mk_json(char *b, size_t bl, uint32_t id, uint8_t type, uint16_t port, int ncond)
{
    switch (type) {
    case DF_RT_EXACT:
        snprintf(b, bl, "{\"id\":%u,\"type\":\"exact\",\"sip\":\"10.9.%u.1\",\"dip\":\"10.9.%u.2\",\"sport\":%u,"
                 "\"dport\":7,\"proto\":17,\"action\":{\"port\":\"p1\"}}", id, id % 256, id % 256, port);
        break;
    case DF_RT_MASK:
        snprintf(b, bl, "{\"id\":%u,\"type\":\"mask\",\"dport\":%u,\"action\":{\"port\":\"p1\"}}", id, port);
        break;
    case DF_RT_KW:
        snprintf(b, bl, "{\"id\":%u,\"type\":\"keyword\",\"pattern\":\"str:K%u_%u\",\"action\":{\"port\":\"p1\"}}",
                 id, id, port);
        break;
    default:
        if (ncond == 1)
            snprintf(b, bl, "{\"id\":%u,\"type\":\"combo\",\"conds\":[{\"type\":\"keyword\",\"pattern\":\"str:C%u_%u\"},"
                     "{\"type\":\"mask\",\"dport\":%u}],\"action\":{\"port\":\"p1\"}}", id, id, port, port);
        else
            snprintf(b, bl, "{\"id\":%u,\"type\":\"combo\",\"any\":[[{\"type\":\"keyword\",\"pattern\":\"str:C%u_%u\"}],"
                     "[{\"type\":\"host\",\"pattern\":\"h%u.example\"}]],\"action\":{\"port\":\"p1\"}}", id, id, port, port);
        break;
    }
}

static int slots_used_published(void)
{
    int n = 0;
    for (int i = 0; i < NID; i++)
        if (MODEL[i].pub)
            n += 1 + (MODEL[i].type == DF_RT_COMBO ? MODEL[i].pub_ncond : 0);
    return n;
}

static void check_model(const char *when, int step)
{
    uint32_t cnt[DF_RT_NTYPES] = {0}, seen[NID] = {0};
    struct df_rule_in r;
    uint8_t st;
    int bad = 0;

    for (int i = 0; i < NID; i++)
        if (MODEL[i].exists)
            cnt[MODEL[i].type]++;
    for (uint8_t t = DF_RT_EXACT; t <= DF_RT_COMBO; t++)
        cnt[t] += BASE_CNT[t];
    for (uint8_t t = DF_RT_EXACT; t <= DF_RT_COMBO; t++)
        if (df_store_count(ST, 0, t) != cnt[t]) {
            fprintf(stderr, "  step %d (%s): count[%u] %u != model %u\n", step, when, t,
                    df_store_count(ST, 0, t), cnt[t]);
            bad = 1;
        }
    for (uint32_t cur = 0; df_store_next(ST, 0, &cur, 0, &r, &st);) {
        uint32_t id = r.rule_id - 1000;
        if (r.rule_id < 1000)
            continue;                                    /* 之前测试留下的规则 */
        if (id >= NID || !MODEL[id].exists || seen[id]++) {
            fprintf(stderr, "  step %d (%s): unexpected rule %u in listing\n", step, when, r.rule_id);
            bad = 1;
            continue;
        }
        if (r.type != MODEL[id].type)
            bad = 1;
        if (r.type == DF_RT_MASK && r.u.m.dport_lo != MODEL[id].port)
            bad = 1;
        if (r.type == DF_RT_EXACT && r.u.x.sport != MODEL[id].port)
            bad = 1;
    }
    for (int i = 0; i < NID; i++)
        if (MODEL[i].exists && !seen[i]) {
            fprintf(stderr, "  step %d (%s): rule %d missing from listing\n", step, when, 1000 + i);
            bad = 1;
        }
    if (df_store_pending(ST, 0) == 0 &&
        df_store_slots_free(ST, 0) != df_store_slots_total(ST, 0) - (uint32_t)slots_used_published() - BASE_USED) {
        fprintf(stderr, "  step %d (%s): slots free %u, expected %u\n", step, when, df_store_slots_free(ST, 0),
                df_store_slots_total(ST, 0) - (uint32_t)slots_used_published() - BASE_USED);
        bad = 1;
    }
    CHECK(!bad);
}

static void test_random_ops(void)
{
    static const uint8_t types[] = {DF_RT_EXACT, DF_RT_MASK, DF_RT_KW, DF_RT_COMBO};
    struct df_err e;

    /* 用户 0 之前测试留下的规则 */
    CHECK_EQ(commit(0), 0);
    BASE_USED = df_store_slots_total(ST, 0) - df_store_slots_free(ST, 0);
    for (uint8_t t = DF_RT_EXACT; t <= DF_RT_COMBO; t++)
        BASE_CNT[t] = df_store_count(ST, 0, t);
    QUIET = 1;
    memset(MODEL, 0, sizeof(MODEL));
    for (int step = 0; step < 4000; step++) {
        uint32_t id = rnd(NID), op = rnd(100);
        struct mrule *m = &MODEL[id];
        char json[512];
        int rc;

        if (op < 30) {                                   /* add */
            uint8_t t = types[rnd(4)];
            uint16_t port = (uint16_t)(1 + rnd(30000));
            int nc = 1 + (int)rnd(2);
            mk_json(json, sizeof(json), 1000 + id, t, port, nc);
            rc = add(0, json);
            if (m->exists) {
                CHECK(rc == -EEXIST);
            } else if (rc == 0) {
                m->exists = 1;
                m->type = t;
                m->port = port;
                m->ncond = nc;
                if (t == DF_RT_EXACT) {
                    m->pub = 1;
                    m->pub_port = port;
                    m->pub_ncond = 0;
                }
            } else {
                CHECK(rc == -EEXIST);                    /* 五元组碰撞 */
            }
        } else if (op < 50) {                            /* del */
            rc = df_store_del(ST, 0, 1000 + id, &e);
            if (!m->exists) {
                CHECK(rc == -ENOENT);
            } else {
                CHECK_EQ(rc, 0);
                m->exists = 0;
                if (m->type == DF_RT_EXACT)
                    m->pub = 0;
            }
        } else if (op < 80) {                            /* replace */
            uint16_t port = rnd(3) == 0 ? m->port : (uint16_t)(1 + rnd(30000));
            int nc = m->type == DF_RT_COMBO && rnd(2) ? 1 + (int)rnd(2) : m->ncond;
            uint8_t t = m->exists ? m->type : types[rnd(4)];
            int imm;
            mk_json(json, sizeof(json), 1000 + id, t, port, nc);
            rc = repl(0, json, &imm);
            if (!m->exists) {
                CHECK(rc == -ENOENT || rc == -EBUSY);
            } else if (rc == 0) {
                m->port = port;
                m->ncond = nc;
                if (imm) {                               /* 立即生效：发布版本也变了 */
                    m->pub_port = port;
                    m->pub_ncond = nc;
                }
            } else {
                CHECK(rc == -EEXIST);
            }
        } else if (op < 92) {                            /* commit */
            CHECK_EQ(commit(0), 0);
            for (int i = 0; i < NID; i++) {
                MODEL[i].pub = MODEL[i].exists;
                MODEL[i].pub_port = MODEL[i].port;
                MODEL[i].pub_ncond = MODEL[i].ncond;
            }
            check_model("commit", step);
        } else {                                         /* rollback */
            df_store_rollback(ST, 0);
            for (int i = 0; i < NID; i++) {
                if (MODEL[i].type == DF_RT_EXACT && MODEL[i].exists == MODEL[i].pub)
                    continue;                            /* 精确规则立即生效，不回滚 */
                MODEL[i].exists = MODEL[i].pub;
                MODEL[i].port = MODEL[i].pub_port;
                MODEL[i].ncond = MODEL[i].pub_ncond;
            }
            check_model("rollback", step);
        }
    }
    QUIET = 0;
    CHECK_EQ(commit(0), 0);
    for (int i = 0; i < NID; i++)
        MODEL[i].pub = MODEL[i].exists;
    check_model("final", 4000);
}

int main(int argc, char **argv)
{
    static const struct t_case tc[] = {
        {"exact_replace", test_exact_replace},
        {"mask_replace", test_mask_replace},
        {"replace_rollback_delete", test_replace_rollback_delete},
        {"prio_with_pending_update", test_prio_with_pending_update},
        {"kw_combo_replace", test_kw_combo_replace},
        {"stats_slot_reuse", test_stats_slot_reuse},
        {"random_ops", test_random_ops},
    };
    (void)argc;
    if (test_eal_init(argv[0], NULL) < 0 || setup() < 0)
        return 1;
    return t_run(tc, DF_ARRAY_SIZE(tc));
}
