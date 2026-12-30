/* SPDX-License-Identifier: BSD-3-Clause */
/* worker 与分发核主循环，见 df_lcore.h。 */
#include <stdio.h>
#include <string.h>

#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_prefetch.h>
#include <rte_rcu_qsbr.h>
#include <rte_ring.h>

#include "ctrl/df_app.h"
#include "dp/df_lcore.h"
#include "dp/df_port.h"
#include "dp/df_worker.h"
#include "flow/df_flow.h"
#include "parse/df_parse.h"
#include "rule/df_rule.h"

#define BURST_MAX 512      /* 配置 burst 的上限 */
#define STAGE_MAX 64       /* 分发核给每个 worker 攒批的上限 */
#define SCRATCH   16384    /* 分发核解析多段报文用的连续缓冲 */

struct pollq {
    uint16_t port_id;
    uint16_t queue;
    uint16_t idx;          /* 端口配置下标 */
};

struct wctx {
    struct df_app    *a;
    struct df_worker *w;
    struct rte_ring  *ring;      /* dispatch 模式的输入 ring */
    unsigned          id;
    uint16_t          burst;
    uint16_t          nq;
    struct pollq      q[DF_MAX_PORTS];
};

struct dctx {
    struct df_app   *a;
    unsigned         id;
    unsigned         nw;
    uint16_t         burst;
    uint16_t         nq;
    uint8_t          inner;
    uint8_t          two_tuple;
    struct pollq     q[DF_MAX_PORTS];
    uint16_t         ndirty;
    uint16_t         dirty[DF_MAX_WORKERS];        /* 本轮有暂存报文的 worker */
    uint8_t          is_dirty[DF_MAX_WORKERS];
    uint16_t         nstage[DF_MAX_WORKERS];
    struct rte_mbuf *stage[DF_MAX_WORKERS][STAGE_MAX];
    uint8_t          scratch[SCRATCH];
};

/* ---------------- worker ---------------- */

static int worker_main(void *arg)
{
    struct wctx *c = arg;
    struct df_app *a = c->a;
    struct df_worker *w = c->w;
    struct rte_rcu_qsbr *qs = a->sh.qs;
    const unsigned id = c->id;
    const uint16_t burst = c->burst;
    struct rte_mbuf *pkts[BURST_MAX];

    rte_rcu_qsbr_thread_register(qs, id);
    rte_rcu_qsbr_thread_online(qs, id);
    /* 每轮记账：收到报文的轮次计为忙，用于每核负载（cyc_busy / cyc_total） */
    if (c->ring != NULL) {
        while (!a->stop) {
            uint64_t t0 = rte_rdtsc(), t1;
            unsigned n = rte_ring_sc_dequeue_burst(c->ring, (void **)pkts, burst, NULL);

            /* in_port 用分发核写在私有区里的值 */
            if (n)
                df_worker_process(w, pkts, (uint16_t)n, 0);
            df_worker_tick(w);
            rte_rcu_qsbr_quiescent(qs, id);
            t1 = rte_rdtsc();
            df_worker_account(w, n ? t1 - t0 : 0, t1 - t0);
        }
    } else {
        while (!a->stop) {
            uint64_t t0 = rte_rdtsc(), t1;
            unsigned got = 0;

            for (uint16_t i = 0; i < c->nq; i++) {
                const struct pollq *q = &c->q[i];
                uint16_t n = rte_eth_rx_burst(q->port_id, q->queue, pkts, burst);

                if (n)
                    df_worker_process(w, pkts, n, q->idx);
                got += n;
            }
            df_worker_tick(w);
            rte_rcu_qsbr_quiescent(qs, id);
            t1 = rte_rdtsc();
            df_worker_account(w, got ? t1 - t0 : 0, t1 - t0);
        }
    }
    df_worker_flush(w);
    df_worker_stats_flush(w);
    rte_rcu_qsbr_thread_offline(qs, id);
    rte_rcu_qsbr_thread_unregister(qs, id);
    rte_free(c);
    return 0;
}

/* ---------------- 分发核 ---------------- */

/* murmur3 fmix32。df_fkey_hash 与 worker 流表 rte_hash 用的是同一个 CRC，
 * 直接取模会让一个 worker 的流全部落在少数几个桶里，所以先打散再取模 */
static inline uint32_t mix32(uint32_t h)
{
    h ^= h >> 16;
    h *= 0x85ebca6bu;
    h ^= h >> 13;
    h *= 0xc2b2ae35u;
    h ^= h >> 16;
    return h;
}

/*
 * 匹配层 key 的对称 hash。TCP/UDP/SCTP 非分片报文用五元组；其他协议（ICMP 的 type/code
 * 两个方向不同）、分片（含首片，保证同一个原始报文的各片到同一个 worker 补端口）和 2tuple
 * 模式只用地址。非 IP 报文返回 0（worker 0）。
 */
static inline uint32_t disp_hash(const struct df_pkt_meta *pm, int inner, int two_tuple)
{
    const struct df_key5 *k = df_match_key(pm, inner);
    struct df_key5 t;
    struct df_fkey fk;

    if (k->family == DF_AF_NONE)
        return 0;
    if (two_tuple || (k->proto != 6 && k->proto != 17 && k->proto != 132) ||
        (pm->frag & DF_FRAG_IS_FRAG)) {
        memset(&t, 0, sizeof(t));
        t.family = k->family;
        memcpy(t.sip, k->sip, sizeof(t.sip));
        memcpy(t.dip, k->dip, sizeof(t.dip));
        k = &t;
    }
    df_fkey_make(&fk, k);
    return df_fkey_hash(&fk);
}

static void disp_send(struct dctx *c, unsigned wi)
{
    unsigned n = c->nstage[wi];
    unsigned sent = rte_ring_enqueue_burst(c->a->wring[wi], (void *const *)c->stage[wi], n, NULL);

    if (sent < n) {
        rte_pktmbuf_free_bulk(&c->stage[wi][sent], n - sent);
        __atomic_fetch_add(&c->a->disp_drops, (uint64_t)(n - sent), __ATOMIC_RELAXED);
    }
    c->nstage[wi] = 0;
}

static void disp_flush(struct dctx *c)
{
    for (uint16_t k = 0; k < c->ndirty; k++) {
        unsigned wi = c->dirty[k];

        if (c->nstage[wi])
            disp_send(c, wi);
        c->is_dirty[wi] = 0;
    }
    c->ndirty = 0;
}

static inline void disp_one(struct dctx *c, struct rte_mbuf *m, uint16_t in_port,
                            const struct df_parse_cfg *pcfg)
{
    struct df_mbuf_priv *pv = rte_mbuf_to_priv(m);
    const uint8_t *d;
    uint16_t len;
    unsigned wi;

    if (DF_LIKELY(m->nb_segs == 1)) {
        d = rte_pktmbuf_mtod(m, const uint8_t *);
        len = m->data_len;
    } else {
        /* 多段报文拷成连续数据再解析，偏移与 worker 线性化后的报文一致 */
        uint32_t pl = rte_pktmbuf_pkt_len(m);

        len = (uint16_t)(pl < SCRATCH ? pl : SCRATCH);
        d = rte_pktmbuf_read(m, 0, len, c->scratch);
        if (d == NULL) {
            d = c->scratch;
            len = 0;
        }
    }
    df_parse(d, len, pcfg, &pv->pm);
    pv->magic = DF_PRIV_PARSED;
    pv->in_port = in_port;

    wi = mix32(disp_hash(&pv->pm, c->inner, c->two_tuple)) % c->nw;
    if (!c->is_dirty[wi]) {
        c->is_dirty[wi] = 1;
        c->dirty[c->ndirty++] = (uint16_t)wi;
    }
    c->stage[wi][c->nstage[wi]++] = m;
    if (c->nstage[wi] == STAGE_MAX)
        disp_send(c, wi);
}

static int disp_main(void *arg)
{
    struct dctx *c = arg;
    struct df_app *a = c->a;
    const struct df_parse_cfg *pcfg = &a->sh.pcfg;
    struct rte_mbuf *pkts[BURST_MAX];

    while (!a->stop) {
        for (uint16_t qi = 0; qi < c->nq; qi++) {
            const struct pollq *q = &c->q[qi];
            uint16_t n = rte_eth_rx_burst(q->port_id, q->queue, pkts, c->burst);

            for (uint16_t i = 0; i < n; i++) {
                if (i + 2 < n)
                    rte_prefetch0(rte_pktmbuf_mtod(pkts[i + 2], void *));
                disp_one(c, pkts[i], q->idx, pcfg);
            }
        }
        disp_flush(c);
    }
    disp_flush(c);
    rte_free(c);
    return 0;
}

/* ---------------- 启动与等待 ---------------- */

/* 收集在每个输入口上下标为 qid 的 RX 队列 */
static uint16_t build_polls(const struct df_app *a, unsigned qid, struct pollq *q, char *desc,
                            size_t dlen)
{
    uint16_t n = 0;
    size_t off = 0;

    desc[0] = '\0';
    for (unsigned p = 0; p < a->cfg.nports; p++) {
        if (!a->cfg.ports[p].rx || qid >= df_port_nb_rxq(a, p))
            continue;
        q[n].port_id = a->cfg.ports[p].port_id;
        q[n].queue = (uint16_t)qid;
        q[n].idx = (uint16_t)p;
        n++;
        if (off < dlen)
            off += (size_t)snprintf(desc + off, dlen - off, "%s%s/q%u", off ? " " : "",
                                    a->cfg.ports[p].name, qid);
    }
    if (n == 0)
        snprintf(desc, dlen, "(none)");
    return n;
}

static int lcore_idle(unsigned lc, struct df_err *e)
{
    if (!rte_lcore_is_enabled(lc) || lc == rte_get_main_lcore()) {
        DF_ERRF(e, "lcore %u is not an enabled worker lcore", lc);
        return -1;
    }
    if (rte_eal_get_lcore_state(lc) != WAIT) {
        DF_ERRF(e, "lcore %u is busy", lc);
        return -1;
    }
    return 0;
}

static int launch_workers(struct df_app *a, struct df_err *e)
{
    const int dispatch = a->cfg.rx_mode == DF_RX_DISPATCH;

    for (unsigned i = 0; i < a->nworkers; i++) {
        unsigned lc = a->worker_lcore[i], s = rte_lcore_to_socket_id(lc);
        struct wctx *c;
        char desc[256];
        int rc;

        if (lcore_idle(lc, e) < 0)
            return -1;
        if (a->w[i] == NULL || a->sh.qs == NULL || (dispatch && a->wring[i] == NULL)) {
            DF_ERRF(e, "worker %u is not set up", i);
            return -1;
        }
        c = rte_zmalloc_socket("df_wctx", sizeof(*c), RTE_CACHE_LINE_SIZE, (int)s);
        if (c == NULL) {
            DF_ERRF(e, "out of memory for worker %u context", i);
            return -1;
        }
        c->a = a;
        c->w = a->w[i];
        c->id = i;
        c->burst = a->cfg.burst;
        if (dispatch) {
            c->ring = a->wring[i];
            snprintf(desc, sizeof(desc), "ring %s", c->ring->name);
        } else {
            c->nq = build_polls(a, i, c->q, desc, sizeof(desc));
            if (c->nq == 0)
                DF_WARN("worker %u has no RX queue to poll", i);
        }
        DF_INFO("worker %u: lcore %u socket %u, rx %s, tx queue %u on every port", i, lc, s, desc, i);
        rc = rte_eal_remote_launch(worker_main, c, lc);
        if (rc != 0) {
            rte_free(c);
            DF_ERRF(e, "launch worker %u on lcore %u: %s", i, lc, rte_strerror(-rc));
            return -1;
        }
    }
    return 0;
}

static int launch_dispatchers(struct df_app *a, struct df_err *e)
{
    for (unsigned i = 0; i < a->ndisp; i++) {
        unsigned lc = a->disp_lcore[i], s = rte_lcore_to_socket_id(lc);
        struct dctx *c;
        char desc[256];
        int rc;

        if (lcore_idle(lc, e) < 0)
            return -1;
        c = rte_zmalloc_socket("df_dctx", sizeof(*c), RTE_CACHE_LINE_SIZE, (int)s);
        if (c == NULL) {
            DF_ERRF(e, "out of memory for dispatcher %u context", i);
            return -1;
        }
        c->a = a;
        c->id = i;
        c->nw = a->nworkers;
        c->burst = a->cfg.burst;
        c->inner = a->sh.match_inner;
        c->two_tuple = a->cfg.disp_hash == DF_DH_2TUPLE;
        c->nq = build_polls(a, i, c->q, desc, sizeof(desc));
        if (c->nq == 0)
            DF_WARN("dispatcher %u has no RX queue to poll", i);
        DF_INFO("dispatcher %u: lcore %u socket %u, rx %s, hash %s over %u workers", i, lc, s, desc,
                c->two_tuple ? "2tuple" : "5tuple", c->nw);
        rc = rte_eal_remote_launch(disp_main, c, lc);
        if (rc != 0) {
            rte_free(c);
            DF_ERRF(e, "launch dispatcher %u on lcore %u: %s", i, lc, rte_strerror(-rc));
            return -1;
        }
    }
    return 0;
}

int df_lcore_launch_all(struct df_app *a, struct df_err *e)
{
    if (a->nworkers == 0 || a->nworkers > DF_MAX_WORKERS || a->cfg.burst == 0 ||
        a->cfg.burst > BURST_MAX) {
        DF_ERRF(e, "bad worker count %u or burst %u", a->nworkers, a->cfg.burst);
        return -1;
    }
    if (a->cfg.rx_mode != DF_RX_DISPATCH)
        a->ndisp = 0;
    else if (a->ndisp == 0 || a->ndisp > DF_MAX_WORKERS) {
        DF_ERRF(e, "dispatch mode needs 1..%d dispatchers", DF_MAX_WORKERS);
        return -1;
    }
    /* 先起 worker，ring 有人消费后再起分发核 */
    if (launch_workers(a, e) < 0 || launch_dispatchers(a, e) < 0) {
        a->stop = 1;
        df_lcore_wait_all(a);
        return -1;
    }
    return 0;
}

void df_lcore_wait_all(struct df_app *a)
{
    unsigned left = 0;

    for (unsigned i = 0; i < a->ndisp; i++)
        rte_eal_wait_lcore(a->disp_lcore[i]);
    for (unsigned i = 0; i < a->nworkers; i++)
        rte_eal_wait_lcore(a->worker_lcore[i]);
    /* 分发核已停，worker 没取走的报文还在 ring 里 */
    for (unsigned i = 0; i < a->nworkers; i++) {
        void *m[64];
        unsigned n;

        if (a->wring[i] == NULL)
            continue;
        while ((n = rte_ring_dequeue_burst(a->wring[i], m, DF_ARRAY_SIZE(m), NULL)) > 0) {
            rte_pktmbuf_free_bulk((struct rte_mbuf **)m, n);
            left += n;
        }
    }
    if (left)
        DF_INFO("freed %u packets left in dispatch rings", left);
}
