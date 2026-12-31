/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * 端到端流水线测试：规则通过 JSON 下发到控制面规则库，报文构造成真实 mbuf 送进 worker，
 * 截获 worker 的发送结果做检查。
 */
#include <stdlib.h>
#include <string.h>

#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_rcu_qsbr.h>
#include <rte_ring.h>
#include <rte_ring_elem.h>

#include "common/df_json.h"
#include "ctrl/df_rulejson.h"
#include "ctrl/df_store.h"
#include "dp/df_worker.h"
#include "pktbuild.h"
#include "rule/df_exact.h"
#include "rule/df_kw.h"
#include "test_env.h"
#include "test_main.h"
#include "tlsbuild.h"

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
    uint8_t  d[2400];
};
static struct cap CAP[64];
static unsigned NCAP;

static uint16_t tx_capture(void *ctx, uint16_t port, struct rte_mbuf **m, uint16_t n)
{
    (void)ctx;
    for (uint16_t i = 0; i < n; i++) {
        if (NCAP < DF_ARRAY_SIZE(CAP)) {
            uint32_t cl = rte_pktmbuf_pkt_len(m[i]);
            CAP[NCAP].port = port;
            CAP[NCAP].len = (uint16_t)cl;
            if (cl > sizeof(CAP[NCAP].d))
                cl = sizeof(CAP[NCAP].d);   /* 巨帧只保存前面一部分 */
            {
                const void *src = rte_pktmbuf_read(m[i], 0, cl, CAP[NCAP].d);
                if (src != CAP[NCAP].d)
                    memcpy(CAP[NCAP].d, src, cl);
            }
            NCAP++;
        }
        rte_pktmbuf_free(m[i]);
    }
    return n;
}

/* ---------------- 名字解析 ---------------- */

static int nm_port(void *c, const char *n)
{
    (void)c;
    for (unsigned i = 0; i < SH.nports; i++)
        if (strcmp(SH.port_name[i], n) == 0)
            return (int)i;
    return -1;
}

static int nm_group(void *c, const char *n)
{
    (void)c;
    for (unsigned i = 0; i < SH.ngroups; i++)
        if (strcmp(SH.grp[i].name, n) == 0)
            return (int)i;
    return -1;
}

static int nm_encap(void *c, unsigned u, const char *n)
{
    (void)c;
    return df_store_encap_id(ST, u, n);
}

static const struct df_names NM = {NULL, nm_port, nm_group, nm_encap, NULL, NULL, NULL};

/* ---------------- 辅助 ---------------- */

static int add_rule(unsigned u, const char *json, int commit)
{
    char err[128];
    struct df_jdoc *d = df_json_parse(json, strlen(json), err, sizeof(err));
    struct df_rule_in r;
    struct df_err e = {{0}};
    int rc;

    if (d == NULL) {
        fprintf(stderr, "  bad json: %s\n", err);
        return -1;
    }
    rc = df_rule_from_json(df_json_root(d), u, &NM, &r, &e);
    df_json_free(d);
    if (rc < 0) {
        fprintf(stderr, "  rule parse: %s\n", e.msg);
        return -1;
    }
    rc = df_store_add(ST, u, &r, &e);
    if (rc < 0) {
        fprintf(stderr, "  rule add: %s\n", e.msg);
        return rc;
    }
    if (commit && (rc = df_store_commit(ST, u, &e)) < 0)
        fprintf(stderr, "  commit: %s\n", e.msg);
    return rc;
}

static void send_pkt(const struct pb *p, uint16_t in_port)
{
    struct rte_mbuf *m = rte_pktmbuf_alloc(MP);
    struct df_mbuf_priv *pv = rte_mbuf_to_priv(m);

    pv->magic = 0;
    memcpy(rte_pktmbuf_append(m, (uint16_t)p->n), p->b, p->n);
    df_worker_set_time(W, NOW);
    df_worker_process(W, &m, 1, in_port);
}

static void reset_cap(void) { NCAP = 0; }

#define IP4(a, b, c, d) (((uint32_t)(a) << 24) | ((b) << 16) | ((c) << 8) | (d))

/* TCP 报文；seq 写入 TCP 头 */
static void tcp_pkt(struct pb *p, uint32_t sip, uint32_t dip, uint16_t sp, uint16_t dp, uint8_t fl,
                    uint32_t seq, const char *payload, uint32_t pad)
{
    pb_init(p);
    pb_eth(p, 0x0800);
    pb_ipv4(p, 6, sip, dip);
    pb_tcp(p, sp, dp, fl, 0);
    wr32(p->b + p->n - 20 + 4, seq);
    if (payload)
        pb_payload(p, payload);
    if (pad)
        pb_zeros(p, pad);
    pb_finish(p);
}

/* ---------------- 环境 ---------------- */

static int setup(void)
{
    struct df_err e = {{0}};
    struct df_store_cfg sc;
    struct df_worker_cfg wc;
    size_t qsz = rte_rcu_qsbr_get_memsize(4);

    MP = rte_pktmbuf_pool_create("tpipe", 8191, 256, (uint16_t)df_mbuf_priv_size(), 2048 + 128,
                                 SOCKET_ID_ANY);
    if (MP == NULL)
        return -1;
    memset(&SH, 0, sizeof(SH));
    SH.nports = 3;
    strcpy(SH.port_name[0], "in0");
    strcpy(SH.port_name[1], "out1");
    strcpy(SH.port_name[2], "out2");
    SH.port_up[0] = SH.port_up[1] = SH.port_up[2] = 1;
    SH.ngroups = 1;
    strcpy(SH.grp[0].name, "g");
    SH.grp[0].n = 2;
    SH.grp[0].member[0] = 1;
    SH.grp[0].member[1] = 2;
    SH.match_inner = 1;
    SH.dev_id = 7;
    SH.slot_id = 3;
    SH.sess_oui[0] = 0x02;
    SH.sess_oui[1] = 0x00;
    SH.sess_oui[2] = 0x5e;
    SH.tcp_timeout = 300;
    SH.tcp_close_timeout = 10;
    SH.udp_timeout = 60;
    SH.nf_active_timeout = 60;
    SH.dyn_default_timeout = 300;
    SH.info_max_pkts = 4;
    SH.nworkers = 1;
    SH.pcfg.vxlan_port[0] = 4789;
    SH.pcfg.n_vxlan_port = 1;
    SH.qs = rte_zmalloc(NULL, qsz, 64);
    rte_rcu_qsbr_init(SH.qs, 4);
    SH.exact = df_exact_create("tpx", 1000, 1000, SH.qs, SOCKET_ID_ANY, &e);
    if (SH.exact == NULL)
        return -1;

    memset(&sc, 0, sizeof(sc));
    sc.nusers = 2;
    sc.lim = (struct df_store_limits){1000, 1000, 1000, 100, 100, 100, 100, 50};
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
    wc.nf_ring_size = 1024;
    wc.reasm_bufs = 16;
    wc.tx_fn = tx_capture;
    wc.manual_time = 1;
    W = df_worker_create(&SH, &wc, &e);
    if (W == NULL) {
        fprintf(stderr, "worker: %s\n", e.msg);
        return -1;
    }
    return 0;
}

/* ---------------- 用例 ---------------- */

static void test_exact_and_priority(void)
{
    struct pb p, r;
    struct df_err e;
    uint32_t id = 2, pr = 200;

    CHECK_EQ(add_rule(0, "{\"id\":1,\"type\":\"exact\",\"prio\":100,\"sip\":\"10.0.0.1\",\"dip\":\"10.0.0.2\","
                         "\"sport\":1000,\"dport\":80,\"proto\":\"tcp\",\"action\":{\"port\":\"out1\"}}", 0), 0);
    tcp_pkt(&p, IP4(10, 0, 0, 1), IP4(10, 0, 0, 2), 1000, 80, 0x18, 1, "abc", 0);
    tcp_pkt(&r, IP4(10, 0, 0, 2), IP4(10, 0, 0, 1), 80, 1000, 0x18, 1, "def", 0);
    reset_cap();
    send_pkt(&p, 0);
    CHECK(NCAP == 1 && CAP[0].port == 1 && CAP[0].len == p.n);
    reset_cap();
    send_pkt(&r, 0);                         /* 单向规则，反向不命中 */
    CHECK_EQ(NCAP, 0);

    /* 带掩码规则优先级更高（数值更小）：已有流的缓存要失效 */
    CHECK_EQ(add_rule(0, "{\"id\":2,\"type\":\"mask\",\"prio\":50,\"dport\":80,\"action\":{\"port\":\"out2\"}}", 1), 0);
    reset_cap();
    send_pkt(&p, 0);
    CHECK(NCAP == 1 && CAP[0].port == 2);

    /* 在线调整优先级 */
    CHECK_EQ(df_store_prio_batch(ST, 0, &id, &pr, 1, &e), 0);
    reset_cap();
    send_pkt(&p, 0);
    CHECK(NCAP == 1 && CAP[0].port == 1);

    /* 删除精确规则后回落到带掩码规则 */
    CHECK_EQ(df_store_del(ST, 0, 1, &e), 0);
    reset_cap();
    send_pkt(&p, 0);
    CHECK(NCAP == 1 && CAP[0].port == 2);

    /* 重复的五元组要拒绝 */
    CHECK_EQ(add_rule(0, "{\"id\":3,\"type\":\"exact\",\"sip\":\"10.0.0.1\",\"dip\":\"10.0.0.2\",\"sport\":1,"
                         "\"dport\":2,\"proto\":6,\"bidir\":true,\"action\":{\"port\":\"out1\"}}", 0), 0);
    CHECK(add_rule(0, "{\"id\":4,\"type\":\"exact\",\"sip\":\"10.0.0.2\",\"dip\":\"10.0.0.1\",\"sport\":2,"
                      "\"dport\":1,\"proto\":6,\"action\":{\"port\":\"out1\"}}", 0) < 0);
}

static void test_keyword_dynamic(void)
{
    struct pb p;

    CHECK_EQ(add_rule(0, "{\"id\":10,\"type\":\"keyword\",\"prio\":10,\"pattern\":\"str:SECRET\","
                         "\"action\":{\"port\":\"out1\",\"bind_dynamic\":true,\"dynamic_timeout\":30}}", 1), 0);
    reset_cap();
    tcp_pkt(&p, IP4(10, 1, 0, 1), IP4(10, 1, 0, 2), 2000, 8080, 0x18, 1, "hello", 0);
    send_pkt(&p, 0);
    CHECK_EQ(NCAP, 0);
    tcp_pkt(&p, IP4(10, 1, 0, 1), IP4(10, 1, 0, 2), 2000, 8080, 0x18, 6, "xxSECRETyy", 0);
    send_pkt(&p, 0);
    CHECK(NCAP == 1 && CAP[0].port == 1);
    /* 后续报文（含反向）不再含关键字，按动态规则全流输出 */
    tcp_pkt(&p, IP4(10, 1, 0, 2), IP4(10, 1, 0, 1), 8080, 2000, 0x18, 1, "resp", 0);
    send_pkt(&p, 0);
    CHECK_EQ(NCAP, 2);
    NOW += 31;                                /* 动态规则老化 */
    tcp_pkt(&p, IP4(10, 1, 0, 1), IP4(10, 1, 0, 2), 2000, 8080, 0x18, 16, "later", 0);
    send_pkt(&p, 0);
    CHECK_EQ(NCAP, 2);
}

static void test_http_host(void)
{
    struct pb p;

    CHECK_EQ(add_rule(0, "{\"id\":20,\"type\":\"host\",\"prio\":20,\"pattern\":\"*.example.com\","
                         "\"action\":{\"port\":\"out2\"}}", 1), 0);
    CHECK_EQ(add_rule(0, "{\"id\":21,\"type\":\"url\",\"prio\":5,\"match\":\"prefix\",\"pattern\":\"www.example.com/vip/\","
                         "\"action\":{\"port\":\"out1\"}}", 1), 0);
    reset_cap();
    tcp_pkt(&p, IP4(10, 2, 0, 1), IP4(10, 2, 0, 2), 3000, 8000, 0x02, 0, NULL, 0);
    send_pkt(&p, 0);
    CHECK_EQ(NCAP, 0);
    tcp_pkt(&p, IP4(10, 2, 0, 1), IP4(10, 2, 0, 2), 3000, 8000, 0x18, 1,
            "GET /a HTTP/1.1\r\nHost: www.Example.com\r\n\r\n", 0);
    send_pkt(&p, 0);
    CHECK(NCAP == 1 && CAP[0].port == 2);
    tcp_pkt(&p, IP4(10, 2, 0, 2), IP4(10, 2, 0, 1), 8000, 3000, 0x18, 1, "HTTP/1.1 200 OK\r\n\r\n", 0);
    send_pkt(&p, 0);
    CHECK(NCAP == 2 && CAP[1].port == 2);

    /* URL 前缀规则优先级更高 */
    reset_cap();
    tcp_pkt(&p, IP4(10, 2, 0, 3), IP4(10, 2, 0, 2), 3001, 8000, 0x18, 1,
            "GET /vip/x HTTP/1.1\r\nHost: www.example.com\r\n\r\n", 0);
    send_pkt(&p, 0);
    CHECK(NCAP == 1 && CAP[0].port == 1);
}

static void test_sni_split(void)
{
    uint8_t ch[4096];
    uint32_t n = tls_client_hello(ch, "pq.example.net", 1700);
    uint32_t first = 1200;
    struct pb p;

    CHECK_EQ(add_rule(0, "{\"id\":30,\"type\":\"sni\",\"prio\":30,\"pattern\":\"pq.example.net\","
                         "\"action\":{\"port\":\"out1\"}}", 1), 0);
    reset_cap();
    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 6, IP4(10, 3, 0, 1), IP4(10, 3, 0, 2));
    pb_tcp(&p, 4000, 443, 0x18, 0);
    wr32(p.b + p.n - 20 + 4, 1000);
    memcpy(pb_put(&p, first), ch, first);
    pb_finish(&p);
    send_pkt(&p, 0);
    CHECK_EQ(NCAP, 0);                        /* SNI 还没收全 */
    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 6, IP4(10, 3, 0, 1), IP4(10, 3, 0, 2));
    pb_tcp(&p, 4000, 443, 0x18, 0);
    wr32(p.b + p.n - 20 + 4, 1000 + first);
    memcpy(pb_put(&p, n - first), ch + first, n - first);
    pb_finish(&p);
    send_pkt(&p, 0);
    CHECK(NCAP == 1 && CAP[0].port == 1);
    CHECK(df_worker_stats(W)->reasm_used >= 1);
}

static void test_combo(void)
{
    struct pb p;

    CHECK_EQ(add_rule(0, "{\"id\":40,\"type\":\"combo\",\"prio\":3,\"conds\":["
                         "{\"type\":\"keyword\",\"pattern\":\"str:MAGIC\"},"
                         "{\"type\":\"mask\",\"dport\":9000},"
                         "{\"type\":\"host\",\"pattern\":\"bad.com\",\"not\":true}],"
                         "\"action\":{\"port\":\"out2\"}}", 1), 0);
    reset_cap();
    tcp_pkt(&p, IP4(10, 4, 0, 1), IP4(10, 4, 0, 2), 5000, 9000, 0x18, 1, "..MAGIC..", 0);
    send_pkt(&p, 0);
    CHECK(NCAP == 1 && CAP[0].port == 2);
    tcp_pkt(&p, IP4(10, 4, 0, 1), IP4(10, 4, 0, 2), 5000, 9001, 0x18, 1, "..MAGIC..", 0);
    send_pkt(&p, 0);
    CHECK_EQ(NCAP, 1);
}

static void test_combo_or_and_strict_json(void)
{
    struct pb p;
    char err[128];
    struct df_err e;
    struct df_rule_in r, r2;
    struct df_jw w;
    struct df_jdoc *d;
    const char *j = "{\"id\":41,\"type\":\"combo\",\"prio\":2,\"any\":["
                    "[{\"type\":\"keyword\",\"pattern\":\"str:ALPHA\"}],"
                    "[{\"type\":\"keyword\",\"pattern\":\"str:BETA\"},{\"type\":\"mask\",\"dport\":9100}]],"
                    "\"action\":{\"port\":\"out1\"}}";

    CHECK_EQ(add_rule(0, j, 1), 0);
    reset_cap();
    tcp_pkt(&p, IP4(10, 4, 1, 1), IP4(10, 4, 1, 2), 5100, 9200, 0x18, 1, "xxALPHAxx", 0);
    send_pkt(&p, 0);                          /* 第一个分支 */
    CHECK(NCAP == 1 && CAP[0].port == 1);
    tcp_pkt(&p, IP4(10, 4, 1, 3), IP4(10, 4, 1, 2), 5101, 9100, 0x18, 1, "xxBETAxx", 0);
    send_pkt(&p, 0);                          /* 第二个分支：BETA 且 dport 9100 */
    CHECK(NCAP == 2 && CAP[1].port == 1);
    tcp_pkt(&p, IP4(10, 4, 1, 4), IP4(10, 4, 1, 2), 5102, 9200, 0x18, 1, "xxBETAxx", 0);
    send_pkt(&p, 0);                          /* BETA 但端口不对：两个分支都不成立 */
    CHECK_EQ(NCAP, 2);

    /* JSON 往返：any 结构保持不变 */
    d = df_json_parse(j, strlen(j), err, sizeof(err));
    CHECK(d && df_rule_from_json(df_json_root(d), 0, &NM, &r, &e) == 0);
    df_json_free(d);
    df_jw_init(&w);
    df_rule_to_json(&w, &r, 0, NULL);
    CHECK(strstr(w.buf, "\"any\":[[") != NULL);
    d = df_json_parse(w.buf, w.len, err, sizeof(err));
    /* 序列化时没有名字解析，端口写成了数字下标 */
    CHECK(d && df_rule_from_json(df_json_root(d), 0, &NM, &r2, &e) == 0);
    CHECK(d && r2.u.combo.ncond == 3 && r2.u.combo.cond[2].clause == 1 && r2.u.combo.cond[0].clause == 0);
    df_json_free(d);
    df_jw_free(&w);

    /* 拼错的字段名要报错，不能把规则悄悄放宽 */
    CHECK(add_rule(0, "{\"id\":42,\"type\":\"mask\",\"dprot\":80,\"action\":{\"port\":\"out1\"}}", 0) < 0);
    CHECK(add_rule(0, "{\"id\":43,\"type\":\"mask\",\"dport\":80,\"action\":{\"port\":\"out1\",\"trunc\":64}}", 0) < 0);
    /* 每个分支都要有肯定的原子条件 */
    CHECK_EQ(add_rule(0, "{\"id\":44,\"type\":\"combo\",\"any\":[[{\"type\":\"keyword\",\"pattern\":\"str:Q\"}],"
                         "[{\"type\":\"mask\",\"dport\":1}]],\"action\":{\"port\":\"out1\"}}", 0), 0);
    CHECK(df_store_commit(ST, 0, &e) < 0);
    df_store_rollback(ST, 0);
}

static void test_stats_all_hits(void)
{
    struct pb p;
    uint32_t rx, rm;

    SH.stats_all_hits = 1;
    CHECK_EQ(add_rule(1, "{\"id\":20,\"type\":\"exact\",\"prio\":5,\"sip\":\"10.11.0.1\",\"dip\":\"10.11.0.2\","
                         "\"sport\":1,\"dport\":2,\"proto\":6,\"action\":{\"port\":\"out1\"}}", 0), 0);
    CHECK_EQ(add_rule(1, "{\"id\":21,\"type\":\"mask\",\"prio\":9,\"dip\":\"10.11.0.0/16\","
                         "\"action\":{\"port\":\"out2\"}}", 1), 0);
    rx = df_store_ridx(ST, 1, 20);
    rm = df_store_ridx(ST, 1, 21);
    reset_cap();
    for (int i = 0; i < 3; i++) {
        tcp_pkt(&p, IP4(10, 11, 0, 1), IP4(10, 11, 0, 2), 1, 2, 0x18, (uint32_t)i, "z", 0);
        send_pkt(&p, 0);
    }
    CHECK(NCAP == 3 && CAP[0].port == 1);    /* 生效的是优先级高的精确规则 */
    df_worker_stats_flush(W);
    CHECK_EQ(SH.u[1].cnt[df_ridx_local(rx)].pkts, 3);
    CHECK_EQ(SH.u[1].cnt[df_ridx_local(rm)].pkts, 3);   /* 命中但未生效的规则也计数 */
    SH.stats_all_hits = 0;
}

static void test_multi_user(void)
{
    struct pb p;

    CHECK_EQ(add_rule(1, "{\"id\":1,\"type\":\"mask\",\"dport\":80,\"action\":{\"port\":\"out2\",\"truncate\":64}}", 1), 0);
    reset_cap();
    tcp_pkt(&p, IP4(10, 5, 0, 1), IP4(10, 5, 0, 2), 6000, 80, 0x18, 1, "payload", 300);
    send_pkt(&p, 0);
    CHECK_EQ(NCAP, 2);                        /* 每个用户一份 */
    CHECK(NCAP == 2 && ((CAP[0].len == p.n && CAP[1].len == 64) || (CAP[1].len == p.n && CAP[0].len == 64)));
    CHECK(df_worker_stats(W)->copies >= 1);
}

static void test_actions(void)
{
    struct pb p;
    char err[128];
    const char *tj = "{\"hex\":\"ffffffffffff0000000000010800"
                     "4500000000000000401100000101010102020202"
                     "100012b500000000\","
                     "\"fields\":[{\"field\":\"len_from\",\"off\":16,\"arg\":14},"
                     "{\"field\":\"ipv4_csum\",\"off\":14},"
                     "{\"field\":\"len_from\",\"off\":38,\"arg\":34},"
                     "{\"field\":\"rule_id\",\"off\":0,\"width\":4}]}";
    struct df_jdoc *d = df_json_parse(tj, strlen(tj), err, sizeof(err));
    struct df_encap en;
    struct df_err e;
    const uint8_t *o;

    CHECK(d != NULL);
    CHECK_EQ(df_encap_from_json(df_json_root(d), &en, &e), 0);
    df_json_free(d);
    CHECK_EQ(en.len, 42);
    CHECK(df_store_add_encap(ST, 1, "e1", &en, &e) > 0);

    CHECK_EQ(add_rule(1, "{\"id\":2,\"type\":\"mask\",\"prio\":10,\"dport\":4444,"
                         "\"action\":{\"port\":\"out1\",\"strip\":[\"tunnel\"],\"mark\":\"smac\",\"encap\":\"e1\"}}", 1), 0);
    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 17, IP4(192, 0, 2, 1), IP4(192, 0, 2, 2));
    pb_udp(&p, 50000, 4789);
    pb_vxlan(&p, 42);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 6, IP4(10, 6, 0, 1), IP4(10, 6, 0, 2));
    pb_tcp(&p, 7000, 4444, 0x18, 0);
    pb_payload(&p, "inner-data");
    pb_finish(&p);
    reset_cap();
    send_pkt(&p, 0);
    CHECK(NCAP == 1 && CAP[0].port == 1);
    if (NCAP != 1)
        return;
    o = CAP[0].d;
    /* 外层：模板 42 字节 + 内层以太网帧（去掉 VXLAN 外层 50 字节） */
    CHECK_EQ(CAP[0].len, 42 + p.n - 50);
    CHECK_EQ(df_rd32(o), 2);                  /* rule_id */
    CHECK_EQ(df_rd16(o + 16), CAP[0].len - 14);   /* 外层 IPv4 总长 */
    CHECK_EQ(df_rd16(o + 38), CAP[0].len - 34);   /* 外层 UDP 长度 */
    {
        uint32_t sum = 0;
        for (int i = 0; i < 20; i += 2)
            sum += (uint32_t)(o[14 + i] << 8 | o[15 + i]);
        while (sum >> 16)
            sum = (sum & 0xffff) + (sum >> 16);
        CHECK_EQ(sum, 0xffff);                /* 校验和正确 */
    }
    /* 内层帧的源 MAC 被标注为 设备7/槽位3/接口0/规则2 */
    CHECK(o[42 + 6] == 7 && o[42 + 7] == 3 && df_rd16(o + 42 + 8) == 0 && df_rd16(o + 42 + 10) == 2);
    CHECK_EQ(df_rd16(o + 42 + 12), 0x0800);
    CHECK_EQ(df_rd16(o + 42 + 14 + 22), 4444);    /* 内层 TCP 目的端口 */
}

static void test_session_dmac_and_group(void)
{
    struct pb p, r;

    CHECK_EQ(add_rule(1, "{\"id\":3,\"type\":\"mask\",\"prio\":10,\"dport\":7777,\"bidir\":true,"
                         "\"action\":{\"group\":\"g\",\"session_dmac\":true}}", 1), 0);
    tcp_pkt(&p, IP4(10, 7, 0, 1), IP4(10, 7, 0, 2), 7100, 7777, 0x18, 1, "q", 0);
    tcp_pkt(&r, IP4(10, 7, 0, 2), IP4(10, 7, 0, 1), 7777, 7100, 0x18, 1, "a", 0);
    reset_cap();
    send_pkt(&p, 0);
    send_pkt(&r, 0);
    CHECK_EQ(NCAP, 2);
    if (NCAP == 2) {
        CHECK(memcmp(CAP[0].d, CAP[1].d, 6) == 0);       /* 同会话同目的 MAC */
        CHECK(CAP[0].d[0] == 0x02 && CAP[0].d[1] == 0x00 && CAP[0].d[2] == 0x5e);
        CHECK(CAP[0].port == CAP[1].port);               /* 同会话进端口组同一成员 */
    }
}

static void test_filters(void)
{
    struct pb p;
    unsigned n;

    CHECK_EQ(add_rule(1, "{\"id\":4,\"type\":\"mask\",\"prio\":10,\"dport\":5555,"
                         "\"action\":{\"port\":\"out1\",\"drop_tcp_no_payload\":true,\"first_n\":3}}", 1), 0);
    reset_cap();
    tcp_pkt(&p, IP4(10, 8, 0, 1), IP4(10, 8, 0, 2), 8100, 5555, 0x02, 0, NULL, 0);
    send_pkt(&p, 0);                          /* SYN，零载荷：过滤 */
    CHECK_EQ(NCAP, 0);
    for (int i = 0; i < 3; i++) {
        tcp_pkt(&p, IP4(10, 8, 0, 1), IP4(10, 8, 0, 2), 8100, 5555, 0x18, (uint32_t)(1 + i), "d", 0);
        send_pkt(&p, 0);
    }
    CHECK_EQ(NCAP, 2);                        /* 第 2、3 包输出，第 4 包超过前 3 包 */

    CHECK_EQ(add_rule(1, "{\"id\":5,\"type\":\"mask\",\"prio\":10,\"dport\":6666,"
                         "\"action\":{\"port\":\"out1\",\"sample\":4}}", 1), 0);
    reset_cap();
    for (int i = 0; i < 8; i++) {
        tcp_pkt(&p, IP4(10, 9, 0, 1), IP4(10, 9, 0, 2), (uint16_t)(9000 + i), 6666, 0x18, 1, "s", 0);
        send_pkt(&p, 0);
    }
    n = NCAP;
    CHECK_EQ(n, 2);
}

static void test_default_and_l2(void)
{
    struct pb p;
    struct df_action a;
    struct df_err e;

    memset(&a, 0, sizeof(a));
    a.verdict = DF_V_FWD;
    a.out = 2;
    CHECK_EQ(df_store_set_default(ST, 1, &a, &e), 0);
    pb_init(&p);
    pb_eth(&p, 0x0806);
    pb_zeros(&p, 28);
    pb_finish(&p);
    reset_cap();
    send_pkt(&p, 0);
    CHECK(NCAP == 1 && CAP[0].port == 2);     /* 只有用户 1 配了默认动作 */

    /* 二层规则：ethertype 匹配非 IP 报文 */
    CHECK_EQ(add_rule(0, "{\"id\":50,\"type\":\"mask\",\"prio\":1,\"ethertype\":\"0x0806\",\"action\":{\"port\":\"out1\"}}", 1), 0);
    reset_cap();
    send_pkt(&p, 0);
    CHECK_EQ(NCAP, 2);
    memset(&a, 0, sizeof(a));
    CHECK_EQ(df_store_set_default(ST, 1, &a, &e), 0);
}

/*
 * 回归（审查 F-01）：单个巨帧的 TCP 载荷超过 TLS/HTTP 拼接缓存（4096 字节），
 * 且看起来像不完整的 HTTP 请求。不能把载荷拷进拼接缓存（原来会堆越界写），应直接放弃拼接。
 */
static void test_jumbo_reassembly(void)
{
    static struct rte_mempool *big;
    const struct df_wstats *ws = df_worker_stats(W);
    uint64_t used0 = ws->reasm_used, fail0 = ws->reasm_fail;
    static const uint32_t sizes[] = {4095, 4096, 4097, 9000, 16000};

    if (big == NULL)
        big = rte_pktmbuf_pool_create("tpipe_big", 63, 0, (uint16_t)df_mbuf_priv_size(), 16384 + 256,
                                      SOCKET_ID_ANY);
    CHECK(big != NULL);
    if (big == NULL)
        return;
    for (unsigned k = 0; k < DF_ARRAY_SIZE(sizes); k++) {
        uint32_t plen = sizes[k], hl = 14 + 20 + 20;
        struct rte_mbuf *m = rte_pktmbuf_alloc(big);
        uint8_t *d;
        struct pb p;

        CHECK(m != NULL);
        if (m == NULL)
            return;
        ((struct df_mbuf_priv *)rte_mbuf_to_priv(m))->magic = 0;
        tcp_pkt(&p, IP4(10, 12, 0, (uint8_t)(1 + k)), IP4(10, 12, 0, 99), (uint16_t)(5000 + k), 8000, 0x18, 1,
                NULL, 0);
        d = (uint8_t *)rte_pktmbuf_append(m, (uint16_t)(hl + plen));
        CHECK(d != NULL);
        if (d == NULL)
            return;
        memcpy(d, p.b, hl);
        memcpy(d + hl, "GET /", 5);                   /* 请求行没有结束：HTTP 解析返回"需要更多数据" */
        memset(d + hl + 5, 'A', plen - 5);
        wr16(d + 14 + 2, (uint16_t)(20 + 20 + plen)); /* IPv4 总长度 */
        df_worker_set_time(W, NOW);
        df_worker_process(W, &m, 1, 0);
    }
    /* 4095 字节的放得下，可以开始拼接；4096 及以上的一律放弃 */
    CHECK_EQ(ws->reasm_used - used0, 1);
    CHECK_EQ(ws->reasm_fail - fail0, 4);
}

static void test_isolation(void)
{
    struct pb p;
    struct df_err e;

    /* 用户 0 提交一条非法关键字（全 0 掩码）：提交失败，旧规则继续生效；用户 1 不受影响 */
    CHECK_EQ(add_rule(0, "{\"id\":60,\"type\":\"keyword\",\"pattern\":\"hex:41\",\"mask\":\"hex:00\","
                         "\"action\":{\"port\":\"out1\"}}", 0), 0);
    CHECK(df_store_commit(ST, 0, &e) < 0);
    CHECK(strstr(e.msg, "60") != NULL);
    CHECK_EQ(df_store_pending(ST, 0), 1);
    df_store_rollback(ST, 0);
    CHECK_EQ(df_store_pending(ST, 0), 0);
    reset_cap();
    tcp_pkt(&p, IP4(10, 1, 0, 9), IP4(10, 1, 0, 8), 2001, 8080, 0x18, 1, "SECRET", 0);
    send_pkt(&p, 0);                          /* 用户 0 的关键字规则仍生效 */
    CHECK(NCAP == 1 && CAP[0].port == 1);
}

static void test_aging_netflow(void)
{
    struct df_flowrec rec;
    unsigned nrec = 0, before = df_flow_count(df_worker_flows(W));

    CHECK(before > 0);
    NOW += 400;
    df_worker_set_time(W, NOW);
    for (int i = 0; i < 100; i++)
        df_worker_tick(W);
    CHECK_EQ(df_flow_count(df_worker_flows(W)), 0);
    while (rte_ring_sc_dequeue_elem(df_worker_nf_ring(W), &rec, sizeof(rec)) == 0)
        nrec++;
    CHECK(nrec >= before);                    /* 每条流至少一个方向的记录 */
    CHECK_EQ(df_worker_stats(W)->flows_expired, before);
}

static void test_stats(void)
{
    uint32_t r = df_store_ridx(ST, 0, 2);

    df_worker_stats_flush(W);
    CHECK(df_ridx_valid(r));
    CHECK(SH.u[0].cnt[df_ridx_local(r)].pkts >= 2);
    CHECK(SH.u[0].cnt[df_ridx_local(r)].bytes > 0);
}

int main(int argc, char **argv)
{
    static const struct t_case tc[] = {
        {"exact_and_priority", test_exact_and_priority},
        {"keyword_dynamic", test_keyword_dynamic},
        {"http_host_url", test_http_host},
        {"sni_split", test_sni_split},
        {"combo", test_combo},
        {"combo_or_strict_json", test_combo_or_and_strict_json},
        {"multi_user", test_multi_user},
        {"actions_strip_mark_encap", test_actions},
        {"session_dmac_group", test_session_dmac_and_group},
        {"filters", test_filters},
        {"default_and_l2", test_default_and_l2},
        {"jumbo_reassembly", test_jumbo_reassembly},
        {"isolation", test_isolation},
        {"stats_all_hits", test_stats_all_hits},
        {"stats", test_stats},
        {"aging_netflow", test_aging_netflow},
    };
    (void)argc;
    if (test_eal_init(argv[0], NULL) < 0 || setup() < 0)
        return 1;
    return t_run(tc, DF_ARRAY_SIZE(tc));
}
