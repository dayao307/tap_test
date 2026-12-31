/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * 带掩码规则优先级调整（分块 ACL）的测试：
 *   1. 差分：通过规则库接口随机增删改、提交、回滚、调整优先级（单条/批量、升/降），用很小的块
 *      强制产生大量块，每步之后随机报文的 ACL 结果与"所有已发布且匹配的规则按当前优先级取最优"
 *      的线性扫描比较；
 *   2. 经过真实 worker：已建流、已缓存 ACL 结果的流，调整后下一个报文用新的最优规则；
 *   3. 资源：反复调整后存活的 rte_acl 上下文数不增长（模块计数 + rte_acl_list_dump）；
 *   4. 计时：10 万条规则（与 dfbench 相同的生成器），单条调整和 1000 条批量调整的耗时。
 * EAL 只用一个 lcore，其余 CPU 留给编译线程（rte_thread_create_control 的 CPU 集合）。
 */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <rte_acl.h>
#include <rte_eal.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_rcu_qsbr.h>

#include "ctrl/df_store.h"
#include "dp/df_worker.h"
#include "flow/df_flow.h"
#include "pktbuild.h"
#include "rule/df_acl.h"
#include "rule/df_exact.h"
#include "rule/df_kw.h"
#include "test_main.h"

int t_fail;
int t_checks;

static struct df_shared SH;
static struct df_store *ST;
static struct df_worker *W;
static struct rte_mempool *MP;

/* ---------------- 环境 ---------------- */

/* 与 test_env.h 相同，另外只给 EAL 一个 lcore，其余 CPU 可以跑编译线程 */
static int eal_init(const char *prog)
{
    char rt[128], lc[16];
    const char *argv[16];
    int argc = 0, cpu = 0;
    cpu_set_t cs;

    if (getenv("RUNTIME_DIRECTORY") == NULL) {
        snprintf(rt, sizeof(rt), "/dev/shm/df-test-%d", (int)getpid());
        mkdir(rt, 0700);
        setenv("RUNTIME_DIRECTORY", rt, 0);
    }
    CPU_ZERO(&cs);
    if (sched_getaffinity(0, sizeof(cs), &cs) == 0)
        while (cpu < CPU_SETSIZE - 1 && !CPU_ISSET(cpu, &cs))
            cpu++;
    snprintf(lc, sizeof(lc), "%d", cpu);
    argv[argc++] = prog;
    argv[argc++] = "--no-huge";
    argv[argc++] = "--no-pci";
    argv[argc++] = "--no-shconf";
    argv[argc++] = "-m";
    argv[argc++] = "3072";
    argv[argc++] = "-l";
    argv[argc++] = lc;
    argv[argc++] = "--log-level=*:warning";
    argv[argc++] = "--no-telemetry";
    if (rte_eal_init(argc, (char **)argv) < 0) {
        fprintf(stderr, "rte_eal_init failed\n");
        return -1;
    }
    return 0;
}

struct cap {
    uint16_t port;
};
static struct cap CAP[64];
static unsigned NCAP;

static uint16_t tx_capture(void *ctx, uint16_t port, struct rte_mbuf **m, uint16_t n)
{
    (void)ctx;
    for (uint16_t i = 0; i < n; i++) {
        if (NCAP < DF_ARRAY_SIZE(CAP))
            CAP[NCAP++].port = port;
        rte_pktmbuf_free(m[i]);
    }
    return n;
}

/* 新建规则库（和 worker）；chunk 为每块规则数 */
static int setup(uint32_t mask_limit, uint32_t chunk, int with_worker)
{
    struct df_err e = {{0}};
    struct df_store_cfg sc;

    if (ST) {
        df_store_free(ST);
        ST = NULL;
    }
    if (W) {
        df_worker_free(W);
        W = NULL;
    }
    memset(&sc, 0, sizeof(sc));
    sc.nusers = 2;
    sc.lim = (struct df_store_limits){100, 100, mask_limit, 10, 10, 10, 10, 10};
    sc.nworkers = 1;
    sc.kw_engine = DF_KWE_AUTO;
    sc.acl_chunk = chunk;
    sc.socket = SOCKET_ID_ANY;
    ST = df_store_create(&SH, &sc, &e);
    if (ST == NULL) {
        fprintf(stderr, "store: %s\n", e.msg);
        return -1;
    }
    if (with_worker) {
        struct df_worker_cfg wc;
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
    }
    return 0;
}

static int global_setup(void)
{
    struct df_err e = {{0}};
    size_t qsz = rte_rcu_qsbr_get_memsize(4);

    MP = rte_pktmbuf_pool_create("tprio", 4095, 128, (uint16_t)df_mbuf_priv_size(), 2048 + 128,
                                 SOCKET_ID_ANY);
    if (MP == NULL)
        return -1;
    memset(&SH, 0, sizeof(SH));
    SH.nports = 4;
    for (unsigned i = 0; i < 4; i++) {
        snprintf(SH.port_name[i], sizeof(SH.port_name[i]), "p%u", i);
        SH.port_up[i] = 1;
    }
    SH.match_inner = 1;
    SH.tcp_timeout = 300;
    SH.tcp_close_timeout = 10;
    SH.udp_timeout = 60;
    SH.dyn_default_timeout = 300;
    SH.info_max_pkts = 4;
    SH.nworkers = 1;
    SH.qs = rte_zmalloc(NULL, qsz, 64);
    rte_rcu_qsbr_init(SH.qs, 4);
    SH.exact = df_exact_create("tpx", 1000, 1000, SH.qs, SOCKET_ID_ANY, &e);
    return SH.exact ? 0 : -1;
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

/* ---------------- 随机规则与报文（与 test_dp 相同的小地址空间，碰撞多） ---------------- */

static uint64_t rs = 0x6a09e667f3bcc908ull;
static uint64_t rnd(void)
{
    rs ^= rs << 13;
    rs ^= rs >> 7;
    rs ^= rs << 17;
    return rs;
}

static void mask_any(struct df_mask_spec *m)
{
    memset(m, 0, sizeof(*m));
    m->sport_hi = m->dport_hi = 0xffff;
    m->vlan_hi = 0xffff;
    m->plen_hi = 0xffff;
}

static void rand_prefix(uint8_t *ip, uint8_t *mask, unsigned alen)
{
    unsigned plen = (unsigned)(rnd() % (alen * 8 + 1));
    for (unsigned i = 0; i < alen; i++) {
        unsigned bits = plen > i * 8 ? (plen - i * 8 >= 8 ? 8 : plen - i * 8) : 0;
        mask[i] = (uint8_t)(bits ? 0xff << (8 - bits) : 0);
        ip[i] = (uint8_t)((i == 0 ? 10 : rnd() % 4) & mask[i]);
    }
}

static void rand_rule(struct df_mask_spec *m)
{
    mask_any(m);
    switch (rnd() % 3) {
    case 0: m->family = DF_AF_V4; break;
    case 1: m->family = DF_AF_V6; break;
    default: break;
    }
    if (m->family) {
        unsigned alen = m->family == DF_AF_V4 ? 4 : 16;
        rand_prefix(m->sip, m->sip_mask, alen);
        rand_prefix(m->dip, m->dip_mask, alen);
    }
    if (rnd() % 2) {
        m->proto = rnd() % 2 ? 6 : 17;
        m->proto_mask = 0xff;
    }
    if (rnd() % 2) {
        m->dport_lo = (uint16_t)(rnd() % 4);
        m->dport_hi = (uint16_t)(m->dport_lo + rnd() % 3);
    }
    if (rnd() % 4 == 0) {
        m->sport_lo = (uint16_t)(rnd() % 4);
        m->sport_hi = (uint16_t)(m->sport_lo + rnd() % 2);
    }
    m->bidir = rnd() % 4 == 0;
    if (rnd() % 4 == 0) {
        m->wide = 1;
        if (rnd() % 2) {
            m->vlan_lo = (uint16_t)(rnd() % 3);
            m->vlan_hi = (uint16_t)(m->vlan_lo + rnd() % 2);
        }
        if (rnd() % 2) {
            m->plen_lo = (uint16_t)(rnd() % 3);
            m->plen_hi = (uint16_t)(m->plen_lo + rnd() % 3);
        }
        if (rnd() % 2) {
            m->tcpf = (uint8_t)rnd();
            m->tcpf_mask = 0x12;
        }
        if (rnd() % 3 == 0) {
            m->smac[5] = (uint8_t)(rnd() % 2 ? 0xaa : 0xab);
            m->smac_mask[5] = 0xff;
        }
        if (rnd() % 4 == 0) {
            m->etype = 0x0800;
            m->etype_mask = 0xffff;
        }
    }
}

static void rand_pkt(struct pb *p)
{
    unsigned fam = (unsigned)(rnd() % 5);   /* 0,1: v4  2,3: v6  4: 非 IP */
    unsigned vlan = (unsigned)(rnd() % 3);
    uint16_t et = fam < 2 ? 0x0800 : fam < 4 ? 0x86DD : 0x0806;

    pb_init(p);
    if (vlan) {
        pb_eth(p, 0x8100);
        pb_vlan(p, (uint16_t)vlan, et);
    } else {
        pb_eth(p, et);
    }
    if (fam == 4) {
        pb_zeros(p, (uint32_t)(rnd() % 3));
        pb_finish(p);
        return;
    }
    if (fam < 2) {
        pb_ipv4(p, rnd() % 2 ? 6 : 17, 0x0a000000 | (uint32_t)(rnd() % 4) << 16 | (uint32_t)(rnd() % 4),
                0x0a000000 | (uint32_t)(rnd() % 4));
    } else {
        pb_ipv6(p, rnd() % 2 ? 6 : 17, (uint8_t)(rnd() % 4), (uint8_t)(rnd() % 4));
        p->b[p->n - 40 + 8] = 10;
        p->b[p->n - 40 + 24] = 10;
    }
    if (p->b[p->n - (fam < 2 ? 20 : 40) + (fam < 2 ? 9 : 6)] == 6)
        pb_tcp(p, (uint16_t)(rnd() % 4), (uint16_t)(rnd() % 4), (uint8_t)rnd(), 0);
    else
        pb_udp(p, (uint16_t)(rnd() % 4), (uint16_t)(rnd() % 4));
    pb_zeros(p, (uint32_t)(rnd() % 4));
    pb_finish(p);
    p->b[6 + 5] = rnd() % 2 ? 0xaa : 0xab;
}

/* ---------------- 规则库操作 ---------------- */

static int add_mask(unsigned u, uint32_t id, uint32_t prio, const struct df_mask_spec *m, uint16_t port)
{
    struct df_rule_in r;
    struct df_err e = {{0}};
    int rc;

    memset(&r, 0, sizeof(r));
    r.rule_id = id;
    r.prio = prio;
    r.type = DF_RT_MASK;
    r.act.verdict = DF_V_FWD;
    r.act.out = port;
    r.u.m = *m;
    rc = df_store_add(ST, u, &r, &e);
    if (rc < 0)
        fprintf(stderr, "  add %u: %s\n", id, e.msg);
    return rc;
}

static int replace_mask(unsigned u, uint32_t id, uint32_t prio, const struct df_mask_spec *m, uint16_t port,
                        int *imm)
{
    struct df_rule_in r;
    struct df_err e = {{0}};
    int rc;

    memset(&r, 0, sizeof(r));
    r.rule_id = id;
    r.prio = prio;
    r.type = DF_RT_MASK;
    r.act.verdict = DF_V_FWD;
    r.act.out = port;
    r.u.m = *m;
    rc = df_store_replace(ST, u, &r, imm, &e);
    if (rc < 0 && rc != -EBUSY)
        fprintf(stderr, "  replace %u: %s\n", id, e.msg);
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

static int prio1(unsigned u, uint32_t id, uint32_t prio)
{
    struct df_err e = {{0}};
    int rc = df_store_prio(ST, u, id, prio, &e);
    if (rc < 0)
        fprintf(stderr, "  prio %u: %s\n", id, e.msg);
    return rc;
}

static int prio_n(unsigned u, const uint32_t *ids, const uint32_t *prios, unsigned n)
{
    struct df_err e = {{0}};
    int rc = df_store_prio_batch(ST, u, ids, prios, n, &e);
    if (rc < 0)
        fprintf(stderr, "  prio batch: %s\n", e.msg);
    return rc;
}

/* ---------------- 当前已发布的 ACL 的查询结果 ---------------- */

/* 用户 u 对报文的 ACL 选中结果（各类别取 meta 当前优先级最优），返回 ridx，0 为未命中 */
static uint32_t acl_lookup(unsigned u, const struct df_pkt_meta *m, const uint8_t *pkt)
{
    const struct df_rt *rt = SH.rt;
    const struct df_rule_meta *meta = SH.u[u].meta;
    unsigned kl[2], nk = 0;
    uint32_t best = 0;

    if (m->key_inner.family == DF_AF_V4) {
        kl[nk++] = DF_ACL_N4;
        kl[nk++] = DF_ACL_W4;
    } else if (m->key_inner.family == DF_AF_V6) {
        kl[nk++] = DF_ACL_N6;
        kl[nk++] = DF_ACL_W6;
    } else {
        kl[nk++] = DF_ACL_L2;
    }
    for (unsigned j = 0; j < nk; j++) {
        uint8_t buf[DF_ACL_INBUF];
        const uint8_t *d = buf;
        uint32_t r = 0;
        if (rt->acl[u][kl[j]] == NULL)
            continue;
        df_acl_fill(kl[j], m, 1, pkt, buf);
        df_acl_classify(rt->acl[u][kl[j]], &d, &r, 1, meta);
        if (r && (best == 0 || meta[df_ridx_local(r)].prio < meta[df_ridx_local(best)].prio))
            best = r;
    }
    return best;
}

/* ---------------- 影子模型 ---------------- */

#define NID 2400

struct mrule {
    uint8_t  cur;          /* 当前定义存在（含暂存新增/修改） */
    uint8_t  pub;          /* 已发布版本存在（数据面在用） */
    uint32_t cur_prio, pub_prio;
    struct df_mask_spec cur_spec, pub_spec;
};

static struct mrule M[2][NID];

/* 优先级：值 * NID + 下标，同一用户内互不相同，结果可以按规则号精确比较 */
static uint32_t mk_prio(uint32_t idx) { return (uint32_t)(rnd() % 100000) * NID + idx; }

static unsigned model_best(unsigned u, const struct df_pkt_meta *m, const uint8_t *pkt, uint32_t *prio)
{
    unsigned best = 0;

    *prio = UINT32_MAX;
    for (unsigned i = 1; i < NID; i++)
        if (M[u][i].pub && M[u][i].pub_prio < *prio && df_mask_match(&M[u][i].pub_spec, m, 1, pkt)) {
            *prio = M[u][i].pub_prio;
            best = i;
        }
    return best;
}

/* 随机报文比较 ACL 结果与线性扫描；返回不一致的个数 */
static unsigned check_packets(unsigned u, unsigned npkts, const char *when, int step, unsigned *hits)
{
    unsigned bad = 0;

    for (unsigned t = 0; t < npkts; t++) {
        struct pb p;
        struct df_pkt_meta m;
        uint32_t want_prio, got_id = 0;
        unsigned want;
        uint32_t r;

        rand_pkt(&p);
        df_parse(p.b, (uint16_t)p.n, NULL, &m);
        want = model_best(u, &m, p.b, &want_prio);
        r = acl_lookup(u, &m, p.b);
        if (r)
            got_id = SH.u[u].meta[df_ridx_local(r)].rule_id;
        if (hits)
            *hits += want != 0;
        if (got_id != want || (r && SH.u[u].meta[df_ridx_local(r)].prio != want_prio)) {
            if (bad < 3)
                fprintf(stderr, "  step %d (%s) user %u: acl rule %u (prio %u) != linear %u (prio %u)\n", step,
                        when, u, got_id, r ? SH.u[u].meta[df_ridx_local(r)].prio : 0, want, want_prio);
            bad++;
        }
    }
    return bad;
}

static unsigned pick(unsigned u, int need_cur, int need_pub)
{
    for (int tries = 0; tries < 10000; tries++) {
        unsigned i = 1 + (unsigned)(rnd() % (NID - 1));
        if ((!need_cur || M[u][i].cur) && (!need_pub || M[u][i].pub) && (M[u][i].cur || M[u][i].pub))
            return i;
    }
    return 0;
}

static void model_commit(unsigned u)
{
    for (unsigned i = 1; i < NID; i++) {
        M[u][i].pub = M[u][i].cur;
        M[u][i].pub_prio = M[u][i].cur_prio;
        M[u][i].pub_spec = M[u][i].cur_spec;
    }
}

static void model_rollback(unsigned u)
{
    for (unsigned i = 1; i < NID; i++) {
        M[u][i].cur = M[u][i].pub;
        M[u][i].cur_prio = M[u][i].pub_prio;
        M[u][i].cur_spec = M[u][i].pub_spec;
    }
}

static uint32_t live_ctx_dump(void);

/*
 * 随机操作序列：单条/批量调整优先级（含暂存新增、暂存删除、暂存修改的规则）、暂存增删、
 * 原地修改（匹配条件变/不变）、提交、回滚，每步之后比较 ACL 结果与线性扫描。
 */
static void test_differential(void)
{
    const unsigned NR0 = 1500, STEPS = 700;
    unsigned bad = 0, hits = 0, nprio = 0, nbatch = 0, gen_same = 0;
    struct df_acl_stats st;

    CHECK_EQ(setup(NID, 48, 0), 0);
    if (ST == NULL)
        return;
    memset(M, 0, sizeof(M));
    for (unsigned u = 0; u < 2; u++) {
        for (unsigned i = 1; i <= (u ? 300 : NR0); i++) {
            struct mrule *r = &M[u][i];
            rand_rule(&r->cur_spec);
            r->cur_prio = mk_prio(i);
            r->cur = 1;
            CHECK_EQ(add_mask(u, i, r->cur_prio, &r->cur_spec, 1), 0);
        }
        CHECK_EQ(commit(u), 0);
        model_commit(u);
    }
    /* N4/N6 每块最多 48 条，W4/W6/L2 按 4 倍 */
    for (unsigned k = 0; k < DF_ACL_NK; k++)
        CHECK(SH.rt->acl[0][k] == NULL ||
              SH.rt->acl[0][k]->n >= SH.rt->acl[0][k]->nrules / (k <= DF_ACL_N6 ? 48 : 192));
    CHECK(SH.rt->acl[0][DF_ACL_N4]->n >= 10 && SH.rt->acl[0][DF_ACL_N6]->n >= 10);
    printf("  user 0: %u rules; chunks per kind:", NR0);
    for (unsigned k = 0; k < DF_ACL_NK; k++)
        printf(" %u", SH.rt->acl[0][k] ? SH.rt->acl[0][k]->n : 0);
    printf("\n");
    bad += check_packets(0, 300, "initial", -1, &hits);

    for (int step = 0; step < (int)STEPS; step++) {
        unsigned op = (unsigned)(rnd() % 100), u = rnd() % 8 == 0 ? 1 : 0, i;
        const char *what = "";
        uint32_t g0 = SH.u[u].gen;

        if (op < 35) {                                   /* 单条调整（已发布的规则） */
            i = pick(u, 0, 1);
            if (i == 0)
                continue;
            {
                uint32_t np = rnd() % 2 ? mk_prio(i) % (M[u][i].pub_prio + 1) : mk_prio(i);   /* 提升或随机 */
                np = np - np % NID + i;
                CHECK_EQ(prio1(u, i, np), 0);
                M[u][i].pub_prio = np;
                if (M[u][i].cur)
                    M[u][i].cur_prio = np;
            }
            what = "prio";
            nprio++;
        } else if (op < 50) {                            /* 批量调整，含重复的规则号 */
            uint32_t ids[64], ps[64];
            unsigned n = 2 + (unsigned)(rnd() % 60);
            for (unsigned q = 0; q < n; q++) {
                /* 多数是已发布的规则，也有暂存新增/修改/删除的 */
                i = rnd() % 5 == 0 ? pick(u, 0, 0) : pick(u, 0, 1);
                ids[q] = i;
                ps[q] = mk_prio(i);
            }
            if (ids[0] == 0)
                continue;
            CHECK_EQ(prio_n(u, ids, ps, n), 0);
            for (unsigned q = 0; q < n; q++) {
                struct mrule *r = &M[u][ids[q]];
                if (r->pub)
                    r->pub_prio = ps[q];
                if (r->cur)
                    r->cur_prio = ps[q];
            }
            what = "batch";
            nbatch++;
        } else if (op < 53) {                            /* 改成同一个优先级：不重编译、不失效缓存 */
            i = pick(u, 1, 1);
            if (i == 0 || M[u][i].cur_prio != M[u][i].pub_prio)
                continue;
            CHECK_EQ(prio1(u, i, M[u][i].pub_prio), 0);
            CHECK_EQ(SH.u[u].gen, g0);
            gen_same++;
            what = "same";
        } else if (op < 63) {                            /* 暂存新增 */
            for (unsigned q = 0; q < 1 + rnd() % 4; q++) {
                i = 1 + (unsigned)(rnd() % (NID - 1));
                if (M[u][i].cur || M[u][i].pub)
                    continue;
                rand_rule(&M[u][i].cur_spec);
                M[u][i].cur_prio = mk_prio(i);
                M[u][i].cur = 1;
                CHECK_EQ(add_mask(u, i, M[u][i].cur_prio, &M[u][i].cur_spec, 1), 0);
            }
            what = "add";
        } else if (op < 71) {                            /* 暂存删除 */
            struct df_err e;
            for (unsigned q = 0; q < 1 + rnd() % 4; q++) {
                i = pick(u, 1, 0);
                if (i == 0)
                    break;
                CHECK_EQ(df_store_del(ST, u, i, &e), 0);
                M[u][i].cur = 0;
            }
            what = "del";
        } else if (op < 79) {                            /* 修改匹配条件（暂存），或只改优先级（立即） */
            int imm = 0, rc;
            struct df_mask_spec sp;
            i = pick(u, 1, 0);
            if (i == 0)
                continue;
            if (rnd() % 3 == 0) {
                uint32_t np = mk_prio(i);
                rc = replace_mask(u, i, np, &M[u][i].cur_spec, 1, &imm);
                CHECK_EQ(rc, 0);
                if (rc == 0) {
                    M[u][i].cur_prio = np;
                    if (imm && M[u][i].pub)
                        M[u][i].pub_prio = np;
                    /* 规格不变：已发布且没有暂存修改时立即生效，否则仍是暂存 */
                    CHECK(!imm || M[u][i].pub);
                }
            } else {
                uint32_t np = mk_prio(i);
                rand_rule(&sp);
                rc = replace_mask(u, i, np, &sp, 1, &imm);
                CHECK_EQ(rc, 0);
                if (rc == 0) {
                    M[u][i].cur_spec = sp;
                    M[u][i].cur_prio = np;
                    if (imm && M[u][i].pub) {        /* 随机规格恰好与发布版本相同 */
                        M[u][i].pub_prio = np;
                        M[u][i].pub_spec = sp;
                    }
                }
            }
            what = "replace";
        } else if (op < 90) {
            CHECK_EQ(commit(u), 0);
            model_commit(u);
            what = "commit";
        } else if (op < 95) {
            df_store_rollback(ST, u);
            model_rollback(u);
            what = "rollback";
        } else {                                         /* 调整暂存新增（未发布）的规则：不影响数据面 */
            uint32_t np;
            i = pick(u, 1, 0);
            if (i == 0 || M[u][i].pub)
                continue;
            np = mk_prio(i);
            CHECK_EQ(prio1(u, i, np), 0);
            M[u][i].cur_prio = np;
            CHECK_EQ(SH.u[u].gen, g0);
            what = "prio-staged";
        }
        bad += check_packets(u, 60, what, step, &hits);
        if (step % 50 == 0)
            bad += check_packets(u ^ 1, 30, what, step, NULL);
    }
    CHECK_EQ(commit(0), 0);
    model_commit(0);
    bad += check_packets(0, 500, "final", (int)STEPS, &hits);
    CHECK_EQ(bad, 0);
    CHECK(hits > 1000);
    CHECK(nprio > 100 && nbatch > 30);
    df_acl_get_stats(&st);
    printf("  %u steps: %u single, %u batch, %u same-prio adjustments; %u packets matched; live ACL contexts %u "
           "(dump %u)\n", STEPS, nprio, nbatch, gen_same, hits, st.live_ctx, live_ctx_dump());
}

/* ---------------- 资源 ---------------- */

/* rte_acl_list_dump 输出到 memfd，数上下文个数 */
static uint32_t live_ctx_dump(void)
{
    int fd = memfd_create("acl_dump", 0), saved;
    uint32_t n = 0;
    struct stat stt;
    char *buf;

    if (fd < 0)
        return UINT32_MAX;
    fflush(stdout);
    saved = dup(1);
    dup2(fd, 1);
    rte_acl_list_dump();
    fflush(stdout);
    dup2(saved, 1);
    close(saved);
    if (fstat(fd, &stt) < 0 || (buf = calloc(1, (size_t)stt.st_size + 1)) == NULL) {
        close(fd);
        return UINT32_MAX;
    }
    if (pread(fd, buf, (size_t)stt.st_size, 0) == stt.st_size)
        for (const char *q = buf; (q = strstr(q, "acl context <")) != NULL; q++)
            n++;
    else
        n = UINT32_MAX;
    free(buf);
    close(fd);
    return n;
}

static uint32_t ctx_in_sets(void)
{
    uint32_t n = 0;
    for (unsigned u = 0; u < DF_MAX_USER; u++)
        for (unsigned k = 0; k < DF_ACL_NK; k++)
            n += SH.rt && SH.rt->acl[u][k] ? SH.rt->acl[u][k]->n : 0;
    return n;
}

static void test_no_leak(void)
{
    struct df_acl_stats st;
    uint32_t c0, d0, sets0;

    CHECK_EQ(setup(NID, 40, 0), 0);
    if (ST == NULL)
        return;
    memset(M, 0, sizeof(M));
    for (unsigned i = 1; i <= 1200; i++) {
        rand_rule(&M[0][i].cur_spec);
        M[0][i].cur_prio = mk_prio(i);
        M[0][i].cur = 1;
        CHECK_EQ(add_mask(0, i, M[0][i].cur_prio, &M[0][i].cur_spec, 1), 0);
    }
    CHECK_EQ(commit(0), 0);
    model_commit(0);
    df_acl_get_stats(&st);
    c0 = st.live_ctx;
    d0 = live_ctx_dump();
    sets0 = ctx_in_sets();
    CHECK_EQ(c0, sets0);           /* 存活的上下文都在当前发布的 set 里 */
    CHECK_EQ(d0, c0);
    for (int it = 0; it < 400; it++) {
        if (it % 100 == 0 || it % 100 == 51) {       /* 只调整优先级时块数不变 */
            df_acl_get_stats(&st);
            c0 = st.live_ctx;
        }
        if (it % 4 == 3) {
            uint32_t ids[40], ps[40];
            for (unsigned q = 0; q < 40; q++) {
                ids[q] = pick(0, 0, 1);
                ps[q] = mk_prio(ids[q]);
                M[0][ids[q]].pub_prio = M[0][ids[q]].cur_prio = ps[q];
            }
            CHECK_EQ(prio_n(0, ids, ps, 40), 0);
        } else {
            unsigned i = pick(0, 0, 1);
            uint32_t p = mk_prio(i);
            CHECK_EQ(prio1(0, i, p), 0);
            M[0][i].pub_prio = M[0][i].cur_prio = p;
        }
        if (it % 100 == 49) {
            df_acl_get_stats(&st);
            CHECK_EQ(st.live_ctx, c0);
        }
        if (it % 100 == 50) {                        /* 中间夹几次提交和回滚（增量提交可能切开块） */
            struct df_mask_spec sp;
            struct df_err e;
            rand_rule(&sp);
            CHECK_EQ(add_mask(0, 5000 + (uint32_t)it, 7, &sp, 1), 0);
            df_store_rollback(ST, 0);
            CHECK_EQ(add_mask(0, 5000 + (uint32_t)it, 7, &sp, 1), 0);
            CHECK_EQ(commit(0), 0);
            CHECK_EQ(df_store_del(ST, 0, 5000 + (uint32_t)it, &e), 0);
            CHECK_EQ(commit(0), 0);
        }
    }
    df_acl_get_stats(&st);
    CHECK_EQ(st.live_ctx, ctx_in_sets());   /* 存活的上下文都在当前发布的 set 里：没有泄漏 */
    CHECK_EQ(st.live_ctx, c0);              /* 最后一段只有优先级调整 */
    CHECK_EQ(live_ctx_dump(), st.live_ctx);
    CHECK_EQ(st.live_chunks, st.live_ctx);
    CHECK(st.live_ctx <= sets0 + 8);
    CHECK_EQ(check_packets(0, 300, "after 400 adjustments", 0, NULL), 0);
    printf("  400 adjustments + 4 commits: live ACL contexts %u -> %u (dump %u -> %u), chunks %u\n", sets0,
           st.live_ctx, d0, live_ctx_dump(), st.live_chunks);
    /* 释放规则库后全部回收 */
    df_store_free(ST);
    ST = NULL;
    df_acl_get_stats(&st);
    CHECK_EQ(st.live_ctx, 0);
    CHECK_EQ(st.live_chunks, 0);
    CHECK_EQ(live_ctx_dump(), 0);
}

/* ---------------- 经过真实 worker ---------------- */

static uint32_t NOW = 100;

static int send(const struct pb *p)
{
    struct rte_mbuf *m = rte_pktmbuf_alloc(MP);
    struct df_mbuf_priv *pv = rte_mbuf_to_priv(m);

    pv->magic = 0;
    memcpy(rte_pktmbuf_append(m, (uint16_t)p->n), p->b, p->n);
    NCAP = 0;
    df_worker_set_time(W, NOW);
    df_worker_process(W, &m, 1, 0);
    return NCAP == 1 ? CAP[0].port : NCAP == 0 ? -1 : 100 + (int)NCAP;
}

#define IP4(a, b, c, d) (((uint32_t)(a) << 24) | ((b) << 16) | ((c) << 8) | (d))

static void flow_pkt(struct pb *p, uint8_t flags, const char *payload)
{
    pb_init(p);
    pb_eth(p, 0x0800);
    pb_ipv4(p, 6, IP4(10, 1, 2, 3), IP4(10, 9, 9, 9));
    pb_tcp(p, 1000, 80, flags, 0);
    if (payload)
        pb_payload(p, payload);
    pb_finish(p);
}

static void v4_prefix(uint8_t *a, uint8_t *m, uint32_t ip, unsigned plen)
{
    df_wr32(a, ip);
    df_wr32(m, plen ? 0xffffffffu << (32 - plen) : 0);
}

/*
 * 已建流（N4 结果缓存在流上）：A（只限目的端口，最野）、B（源 /8）、C（五元组全精确）
 * 落在不同的块里；调整优先级后同一条流的下一个报文改用新的最优规则。
 * D 是带 TCP 标志条件的规则（W4，每包查找）。
 */
static void test_worker_flow(void)
{
    struct df_mask_spec a, b, c, d, nb;
    struct pb p;
    uint32_t ra, rb, rc_, gen0;
    int ca, cb, cc, imm = 0;

    CHECK_EQ(setup(2000, 32, 1), 0);
    if (ST == NULL || W == NULL)
        return;
    /* 噪声规则：20.0.0.0/8 里的各种前缀，和测试流不重叠 */
    for (uint32_t i = 0; i < 600; i++) {
        struct df_mask_spec m;
        mask_any(&m);
        m.family = DF_AF_V4;
        v4_prefix(m.sip, m.sip_mask, 0x14000000u | (uint32_t)(rnd() & 0xffffff), 8 + (unsigned)(rnd() % 25));
        if (rnd() % 2)
            v4_prefix(m.dip, m.dip_mask, 0x15000000u | (uint32_t)(rnd() & 0xffffff), 8 + (unsigned)(rnd() % 25));
        if (rnd() % 2) {
            m.proto = 6;
            m.proto_mask = 0xff;
        }
        if (rnd() % 2)
            m.dport_lo = m.dport_hi = (uint16_t)(rnd() % 1000);
        m.bidir = rnd() % 8 == 0;
        CHECK_EQ(add_mask(0, 1000 + i, 1000 + i, &m, 3), 0);
    }
    mask_any(&a);
    a.proto = 6;
    a.proto_mask = 0xff;
    a.dport_lo = a.dport_hi = 80;
    b = a;
    b.family = DF_AF_V4;
    v4_prefix(b.sip, b.sip_mask, IP4(10, 0, 0, 0), 8);
    c = b;
    v4_prefix(c.sip, c.sip_mask, IP4(10, 1, 2, 3), 32);
    v4_prefix(c.dip, c.dip_mask, IP4(10, 9, 9, 9), 32);
    c.sport_lo = c.sport_hi = 1000;
    d = b;
    d.wide = 1;
    d.tcpf = d.tcpf_mask = 0x08;           /* PSH */
    CHECK_EQ(add_mask(0, 1, 300, &a, 1), 0);
    CHECK_EQ(add_mask(0, 2, 200, &b, 2), 0);
    CHECK_EQ(add_mask(0, 3, 100, &c, 3), 0);
    CHECK_EQ(add_mask(0, 4, 400, &d, 0), 0);
    CHECK_EQ(commit(0), 0);
    ra = df_store_ridx(ST, 0, 1);
    rb = df_store_ridx(ST, 0, 2);
    rc_ = df_store_ridx(ST, 0, 3);
    ca = df_acl_chunk_of(SH.rt->acl[0][DF_ACL_N4], ra);
    cb = df_acl_chunk_of(SH.rt->acl[0][DF_ACL_N4], rb);
    cc = df_acl_chunk_of(SH.rt->acl[0][DF_ACL_N4], rc_);
    printf("  N4: %u chunks; rules A/B/C in chunks %d/%d/%d; W4 %u chunk(s)\n", SH.rt->acl[0][DF_ACL_N4]->n, ca,
           cb, cc, SH.rt->acl[0][DF_ACL_W4] ? SH.rt->acl[0][DF_ACL_W4]->n : 0);
    CHECK(ca >= 0 && cb >= 0 && cc >= 0 && ca != cb && cb != cc && ca != cc);
    CHECK(SH.rt->acl[0][DF_ACL_N4]->n >= 10);

    /* 建流：SYN（不带 PSH）、数据包；C 最优 */
    flow_pkt(&p, 0x02, NULL);
    CHECK_EQ(send(&p), 3);
    flow_pkt(&p, 0x10, "x");
    CHECK_EQ(send(&p), 3);
    CHECK_EQ(df_flow_count(df_worker_flows(W)), 1);

    /* 降低 C：B 最优（A、C 所在的块不同） */
    gen0 = SH.u[0].gen;
    CHECK_EQ(prio1(0, 3, 250), 0);
    CHECK(SH.u[0].gen != gen0);
    CHECK_EQ(send(&p), 2);
    /* 提升 A：A 最优 */
    CHECK_EQ(prio1(0, 1, 50), 0);
    CHECK_EQ(send(&p), 1);
    /* 批量：A、B 降低，C 提升到最高 */
    {
        uint32_t ids[3] = {1, 2, 3}, ps[3] = {500, 450, 10};
        CHECK_EQ(prio_n(0, ids, ps, 3), 0);
    }
    CHECK_EQ(send(&p), 3);
    /* W4 规则 D 提升到最高：带 PSH 的报文命中 D，不带的仍是 C */
    CHECK_EQ(prio1(0, 4, 5), 0);
    flow_pkt(&p, 0x18, "y");
    CHECK_EQ(send(&p), 0);
    flow_pkt(&p, 0x10, "z");
    CHECK_EQ(send(&p), 3);
    /* 改成同一个优先级：不重编译，缓存不失效 */
    gen0 = SH.u[0].gen;
    CHECK_EQ(prio1(0, 3, 10), 0);
    CHECK_EQ(SH.u[0].gen, gen0);
    CHECK_EQ(send(&p), 3);

    /* 暂存修改 B（匹配条件变了）：提交前旧版本生效，调整优先级立即作用到旧版本 */
    nb = b;
    nb.dport_lo = nb.dport_hi = 81;
    CHECK_EQ(replace_mask(0, 2, 450, &nb, 2, &imm), 0);
    CHECK_EQ(imm, 0);
    CHECK_EQ(prio1(0, 2, 1), 0);
    CHECK_EQ(send(&p), 2);
    CHECK_EQ(commit(0), 0);              /* 新版本 dport 81，不再匹配 */
    CHECK_EQ(send(&p), 3);
    /* 暂存删除 C：提交前仍生效，调整优先级也生效 */
    {
        struct df_err e;
        CHECK_EQ(df_store_del(ST, 0, 3, &e), 0);
    }
    CHECK_EQ(prio1(0, 1, 2), 0);
    CHECK_EQ(send(&p), 1);
    CHECK_EQ(prio1(0, 3, 1), 0);
    CHECK_EQ(send(&p), 3);
    df_store_rollback(ST, 0);            /* 回滚删除：C 保留，优先级是调整后的 1 */
    CHECK_EQ(send(&p), 3);
    {
        struct df_rule_in r;
        CHECK_EQ(df_store_get(ST, 0, 3, &r, NULL), 0);
        CHECK_EQ(r.prio, 1);
    }
    CHECK_EQ(df_flow_count(df_worker_flows(W)), 1);   /* 始终是同一条流 */
}

/* ---------------- 增量提交 ---------------- */

/* 提交只重编译成员有增删的块；被删规则所在的块必须被替换（规格在宽限期之后才释放） */
static void test_incremental_commit(void)
{
    struct df_acl_stats st;
    struct df_err e;
    uint32_t n4, ridx;
    int c_old;

    CHECK_EQ(setup(NID, 64, 0), 0);
    if (ST == NULL)
        return;
    memset(M, 0, sizeof(M));
    for (unsigned i = 1; i <= 2000; i++) {
        rand_rule(&M[0][i].cur_spec);
        M[0][i].cur_spec.wide = 0;            /* 只用 N4/N6，块数多 */
        M[0][i].cur_prio = mk_prio(i);
        M[0][i].cur = 1;
        CHECK_EQ(add_mask(0, i, M[0][i].cur_prio, &M[0][i].cur_spec, 1), 0);
    }
    CHECK_EQ(commit(0), 0);
    model_commit(0);
    n4 = SH.rt->acl[0][DF_ACL_N4]->n;
    CHECK(n4 >= 15);

    /* 新增一条 IPv4 规则：只重编译一个块 */
    {
        unsigned i = 2001;
        mask_any(&M[0][i].cur_spec);
        M[0][i].cur_spec.family = DF_AF_V4;
        M[0][i].cur_spec.sip[0] = 10;
        M[0][i].cur_spec.sip_mask[0] = 0xff;
        M[0][i].cur_prio = mk_prio(i);
        M[0][i].cur = 1;
        CHECK_EQ(add_mask(0, i, M[0][i].cur_prio, &M[0][i].cur_spec, 1), 0);
        CHECK_EQ(commit(0), 0);
        model_commit(0);
        df_acl_get_stats(&st);
        CHECK(st.jobs >= 1 && st.jobs <= 2);
        CHECK(df_acl_chunk_of(SH.rt->acl[0][DF_ACL_N4], df_store_ridx(ST, 0, i)) >= 0);
        CHECK_EQ(check_packets(0, 200, "incremental add", 0, NULL), 0);
    }
    /* 删除一条 IPv4 规则：它所在的块被替换，其余块共享 */
    {
        unsigned i;
        for (i = 1; i <= 2000 && M[0][i].cur_spec.family != DF_AF_V4; i++)
            ;
        ridx = df_store_ridx(ST, 0, i);
        c_old = df_acl_chunk_of(SH.rt->acl[0][DF_ACL_N4], ridx);
        CHECK(c_old >= 0);
        CHECK_EQ(df_store_del(ST, 0, i, &e), 0);
        M[0][i].cur = 0;
        CHECK_EQ(commit(0), 0);
        model_commit(0);
        df_acl_get_stats(&st);
        CHECK_EQ(st.jobs, 1);
        CHECK_EQ(df_acl_chunk_of(SH.rt->acl[0][DF_ACL_N4], ridx), -1);
        CHECK_EQ(check_packets(0, 200, "incremental delete", 0, NULL), 0);
    }
    /* 修改匹配条件：旧版本所在的块和新版本插入的块重编译 */
    {
        unsigned i = 7;
        int imm;
        struct df_mask_spec sp = M[0][i].cur_spec;
        sp.dport_lo = 0;
        sp.dport_hi = 1;
        if (!memcmp(&sp, &M[0][i].cur_spec, sizeof(sp)))
            sp.dport_hi = 2;
        CHECK_EQ(replace_mask(0, i, M[0][i].cur_prio, &sp, 1, &imm), 0);
        M[0][i].cur_spec = sp;
        CHECK_EQ(commit(0), 0);
        model_commit(0);
        df_acl_get_stats(&st);
        CHECK(st.jobs >= 1 && st.jobs <= 6);
        CHECK_EQ(check_packets(0, 200, "incremental replace", 0, NULL), 0);
    }
    /* 删掉大部分规则：整类重新切块，块数随规则数减少 */
    for (unsigned i = 1; i <= 1900; i++)
        if (M[0][i].cur) {
            CHECK_EQ(df_store_del(ST, 0, i, &e), 0);
            M[0][i].cur = 0;
        }
    CHECK_EQ(commit(0), 0);
    model_commit(0);
    CHECK(SH.rt->acl[0][DF_ACL_N4] == NULL || SH.rt->acl[0][DF_ACL_N4]->n < n4 / 4);
    CHECK_EQ(check_packets(0, 200, "mass delete", 0, NULL), 0);
    df_acl_get_stats(&st);
    CHECK_EQ(st.live_ctx, ctx_in_sets());
    printf("  %u N4 chunks; add/delete/replace one rule rebuilds 1-2 chunks; after deleting 95%%: %u chunks\n", n4,
           SH.rt->acl[0][DF_ACL_N4] ? SH.rt->acl[0][DF_ACL_N4]->n : 0);
}

/* ---------------- 10 万条规则计时 ---------------- */

/* 与 dfbench 相同的带掩码规则生成器（用户 0、种子 20240601），计时与 dfbench 可比 */
static inline uint64_t mix64(uint64_t x)
{
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ull;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebull;
    x ^= x >> 31;
    return x;
}

struct brng {
    uint64_t s;
};

static inline uint64_t brnd(struct brng *r) { return mix64(r->s += 0x9E3779B97F4A7C15ull); }
static inline uint32_t brndn(struct brng *r, uint32_t n)
{
    return n ? (uint32_t)(((brnd(r) >> 32) * (uint64_t)n) >> 32) : 0;
}

static struct brng brng_of(unsigned cls, unsigned u, uint64_t i, unsigned k)
{
    struct brng r = {mix64(20240601ull ^ ((uint64_t)cls << 58) ^ ((uint64_t)u << 54) ^ ((uint64_t)k << 48) ^ i)};
    return r;
}

static void bv6(uint8_t *a, uint16_t sub, struct brng *r)
{
    uint64_t x = brnd(r), y = brnd(r);
    memset(a, 0, 16);
    a[0] = 0x20;
    a[1] = 0x01;
    a[2] = 0x0d;
    a[3] = 0xb8;
    df_wr16(a + 4, sub);
    df_wr16(a + 6, (uint16_t)x);
    df_wr32(a + 8, (uint32_t)(y >> 32));
    df_wr32(a + 12, (uint32_t)y);
}

static void bmask(uint8_t *m, unsigned plen, unsigned alen)
{
    memset(m, 0, 16);
    for (unsigned b = 0; b < alen; b++) {
        unsigned bits = plen > 8 * b ? plen - 8 * b : 0;
        m[b] = bits >= 8 ? 0xff : (uint8_t)(0xff << (8 - bits));
    }
}

static void bench_mask(unsigned u, uint32_t i, struct df_mask_spec *m)
{
    static const uint8_t pl4[] = {8, 16, 20, 24, 24, 24, 24, 24, 28, 32, 32, 32};
    static const uint8_t pl6[] = {48, 56, 64, 64, 64, 64, 64, 96, 128, 128};
    static const uint16_t ports[8] = {80, 443, 8080, 53, 22, 25, 8443, 123};
    static const uint8_t smac[6] = {0x00, 0x66, 0x77, 0x88, 0x99, 0xaa};
    struct brng r = brng_of(2, u, i, 0);
    unsigned x = brndn(&r, 1000), alen, pl;

    mask_any(m);
    if (x == 0) {
        m->wide = 1;
        m->etype = 0x88cc;
        m->etype_mask = 0xffff;
        return;
    }
    m->family = brndn(&r, 100) < 20 ? DF_AF_V6 : DF_AF_V4;
    alen = m->family == DF_AF_V6 ? 16 : 4;
    if (m->family == DF_AF_V6) {
        pl = pl6[brndn(&r, sizeof(pl6))];
        bv6(m->sip, 0x0020, &r);
    } else {
        pl = brndn(&r, 100) < 1 ? 8 : pl4[1 + brndn(&r, sizeof(pl4) - 1)];
        df_wr32(m->sip, 0x14000000u | ((uint32_t)brnd(&r) & 0xffffff));
    }
    bmask(m->sip_mask, pl, alen);
    for (unsigned b = 0; b < alen; b++)
        m->sip[b] &= m->sip_mask[b];
    if (brnd(&r) & 1) {
        if (m->family == DF_AF_V6) {
            pl = pl6[brndn(&r, sizeof(pl6))];
            bv6(m->dip, 0x0021, &r);
        } else {
            pl = pl4[1 + brndn(&r, sizeof(pl4) - 1)];
            df_wr32(m->dip, 0x15000000u | ((uint32_t)brnd(&r) & 0xffffff));
        }
        bmask(m->dip_mask, pl, alen);
        for (unsigned b = 0; b < alen; b++)
            m->dip[b] &= m->dip_mask[b];
    }
    x = brndn(&r, 100);
    if (x < 60) {
        m->proto = 6;
        m->proto_mask = 0xff;
    } else if (x < 85) {
        m->proto = 17;
        m->proto_mask = 0xff;
    }
    if (brndn(&r, 100) < 20) {
        uint32_t lo = 1024 + brndn(&r, 60000), hi = lo + (1u << brndn(&r, 11)) - 1;
        m->sport_lo = (uint16_t)lo;
        m->sport_hi = (uint16_t)(hi > 65535 ? 65535 : hi);
    }
    x = brndn(&r, 100);
    if (x < 40) {
        m->dport_lo = m->dport_hi = ports[brndn(&r, 8)];
    } else if (x < 70) {
        uint32_t lo = 1 + brndn(&r, 60000), hi = lo + (1u << brndn(&r, 13)) - 1;
        m->dport_lo = (uint16_t)lo;
        m->dport_hi = (uint16_t)(hi > 65535 ? 65535 : hi);
    }
    m->bidir = brndn(&r, 100) < 10;
    if (brndn(&r, 100) < 2) {
        m->wide = 1;
        switch (brndn(&r, 4)) {
        case 0: m->plen_lo = 1; m->plen_hi = 1500; break;
        case 1: m->tcpf = 0x10; m->tcpf_mask = 0x10; break;
        case 2: memcpy(m->smac, smac, 6); memset(m->smac_mask, 0xff, 6); break;
        default:
            m->etype = m->family == DF_AF_V6 ? 0x86dd : 0x0800;
            m->etype_mask = 0xffff;
            break;
        }
    }
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

static void test_timing_100k(void)
{
    enum { NR = 100000, NSINGLE = 15, NBATCH = 1000 };
    static struct df_mask_spec spec[NR];
    static uint32_t prio[NR + 1];
    static uint32_t ids[NBATCH], ps[NBATCH];
    uint64_t t0, commit_ns, single[NSINGLE], batch_ns;
    struct df_acl_stats st;
    struct brng r = {0x5eed};

    if (getenv("DF_TEST_QUICK")) {
        printf("  skipped (DF_TEST_QUICK)\n");
        return;
    }
    CHECK_EQ(setup(NR + 2000, 0, 0), 0);
    if (ST == NULL)
        return;
    for (uint32_t i = 0; i < NR; i++) {
        struct brng pr = brng_of(2, 0, i, 7);
        bench_mask(0, i, &spec[i]);
        prio[i + 1] = brndn(&pr, 1000000);
        if (add_mask(0, i + 1, prio[i + 1], &spec[i], 1) < 0) {
            CHECK(0);
            return;
        }
    }
    t0 = now_ns();
    CHECK_EQ(commit(0), 0);
    commit_ns = now_ns() - t0;
    df_acl_get_stats(&st);
    printf("  commit %u rules: %.3f s (%u chunk builds, %u splits, %u threads, max chunk cpu %.3f s); chunks:",
           NR, commit_ns / 1e9, st.jobs, st.splits, st.threads, st.cpu_ns_max / 1e9);
    for (unsigned k = 0; k < DF_ACL_NK; k++)
        printf(" %u", SH.rt->acl[0][k] ? SH.rt->acl[0][k]->n : 0);
    printf("\n");
    for (unsigned k = 0; k < NSINGLE; k++) {
        uint32_t id = 1 + brndn(&r, NR), np = brndn(&r, 1000000);
        t0 = now_ns();
        CHECK_EQ(prio1(0, id, np), 0);
        single[k] = now_ns() - t0;
        prio[id] = np;
    }
    qsort(single, NSINGLE, sizeof(single[0]), cmp_u64);
    for (unsigned k = 0; k < NBATCH; k++) {
        ids[k] = 1 + brndn(&r, NR);
        ps[k] = brndn(&r, 1000000);
    }
    t0 = now_ns();
    CHECK_EQ(prio_n(0, ids, ps, NBATCH), 0);
    batch_ns = now_ns() - t0;
    df_acl_get_stats(&st);
    for (unsigned k = 0; k < NBATCH; k++)
        prio[ids[k]] = ps[k];
    printf("  single adjustment: median %.3f s, max %.3f s; batch of %u: %.3f s (%u chunks rebuilt, %u threads)\n",
           single[NSINGLE / 2] / 1e9, single[NSINGLE - 1] / 1e9, NBATCH, batch_ns / 1e9, st.jobs, st.threads);
    /* 宽松上限：其他人同时占用 CPU */
    CHECK(single[NSINGLE / 2] < 2000000000ull);
    CHECK(batch_ns < 20000000000ull);
    /* 增量提交：新增 1 条、新增 1000 条、再删掉 */
    {
        uint64_t t1, t1000, tdel;
        struct df_err e;
        t0 = now_ns();
        CHECK_EQ(add_mask(0, NR + 1, 5, &spec[3], 1), 0);
        CHECK_EQ(commit(0), 0);
        t1 = now_ns() - t0;
        df_acl_get_stats(&st);
        printf("  incremental commit of 1 rule: %.3f s (%u chunks rebuilt)", t1 / 1e9, st.jobs);
        t0 = now_ns();
        for (uint32_t k = 0; k < 1000; k++)
            CHECK_EQ(add_mask(0, NR + 2 + k, brndn(&r, 1000000), &spec[brndn(&r, NR)], 1), 0);
        CHECK_EQ(commit(0), 0);
        t1000 = now_ns() - t0;
        df_acl_get_stats(&st);
        printf(", 1000 rules: %.3f s (%u chunks rebuilt)", t1000 / 1e9, st.jobs);
        t0 = now_ns();
        for (uint32_t k = 0; k < 1001; k++)
            CHECK_EQ(df_store_del(ST, 0, NR + 1 + k, &e), 0);
        CHECK_EQ(commit(0), 0);
        tdel = now_ns() - t0;
        df_acl_get_stats(&st);
        printf(", delete them: %.3f s (%u chunks rebuilt)\n", tdel / 1e9, st.jobs);
        CHECK(t1 < 5000000000ull);
    }
    /* 抽查正确性：命中 dfbench 规则地址空间的报文 */
    {
        unsigned bad = 0, hit = 0;
        for (unsigned t = 0; t < 150; t++) {
            uint32_t j = brndn(&r, NR), best = 0, bp = UINT32_MAX, got;
            const struct df_mask_spec *s = &spec[j];
            struct pb p;
            struct df_pkt_meta m;
            if (s->family != DF_AF_V4 || s->wide)
                continue;
            pb_init(&p);
            pb_eth(&p, 0x0800);
            pb_ipv4(&p, s->proto_mask ? s->proto : 6, df_rd32(s->sip) | (uint32_t)(brnd(&r) & ~df_rd32(s->sip_mask)),
                    df_rd32(s->dip) | (uint32_t)(brnd(&r) & ~df_rd32(s->dip_mask)));
            if ((s->proto_mask ? s->proto : 6) == 6)
                pb_tcp(&p, s->sport_lo, s->dport_lo, 0x10, 0);
            else
                pb_udp(&p, s->sport_lo, s->dport_lo);
            pb_finish(&p);
            df_parse(p.b, (uint16_t)p.n, NULL, &m);
            for (uint32_t q = 0; q < NR; q++)
                if (prio[q + 1] < bp && df_mask_match(&spec[q], &m, 1, p.b)) {
                    bp = prio[q + 1];
                    best = q + 1;
                }
            got = acl_lookup(0, &m, p.b);
            hit += best != 0;
            if (got == 0 || SH.u[0].meta[df_ridx_local(got)].prio != bp) {
                if (bad < 3)
                    fprintf(stderr, "  100k: acl %u != linear %u (prio %u)\n",
                            got ? SH.u[0].meta[df_ridx_local(got)].rule_id : 0, best, bp);
                bad++;
            }
        }
        CHECK_EQ(bad, 0);
        CHECK(hit > 50);
    }
}

int main(int argc, char **argv)
{
    static const struct t_case tc[] = {
        {"differential", test_differential},
        {"no_leak", test_no_leak},
        {"worker_flow", test_worker_flow},
        {"incremental_commit", test_incremental_commit},
        {"timing_100k", test_timing_100k},
    };
    int rc;

    (void)argc;
    if (eal_init(argv[0]) < 0 || global_setup() < 0)
        return 1;
    rc = t_run(tc, DF_ARRAY_SIZE(tc));
    df_store_free(ST);
    if (W)
        df_worker_free(W);
    return rc;
}
