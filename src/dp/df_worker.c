/* SPDX-License-Identifier: BSD-3-Clause */
#include <stdio.h>
#include <string.h>
#include <sys/time.h>

#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_prefetch.h>
#include <rte_rcu_qsbr.h>
#include <rte_ring.h>
#include <rte_ring_elem.h>

#include "dp/df_action.h"
#include "dp/df_worker.h"
#include "proto/df_proto.h"
#include "rule/df_combo.h"
#include "rule/df_exact.h"
#include "rule/df_info.h"
#include "rule/df_kw.h"

#define BURST_MAX   64
#define SC_BITS     12
#define SC_SIZE     (1u << SC_BITS)
#define FRAG_BITS   12
#define FRAG_SIZE   (1u << FRAG_BITS)
#define FRAG_TTL    30
#define REASM_MAX   4096
#define MAX_ATOMS   32
#define MAX_OUT     DF_MAX_USER
#define TOP_BUDGET  256          /* FLOW_TOP 每轮循环最多检查的流数（不长时间停顿收包） */

struct df_reasm {
    struct df_reasm *next;
    uint32_t len;
    uint32_t next_seq;
    uint8_t  data[REASM_MAX];
};

struct sc_ent {
    uint32_t ridx;
    uint16_t inc;      /* 规则下标的化身号：下标被新规则复用后，旧的累计值不能记到新规则上 */
    uint16_t pad;
    uint32_t pkts;
    uint32_t pad2;
    uint64_t bytes;
};

struct frag_ent {
    uint64_t fp;
    uint32_t ts;
    uint16_t sport, dport;
};

struct txbuf {
    uint16_t n;
    struct rte_mbuf *m[BURST_MAX];
};

/* 进行中的 FLOW_TOP 扫描：小顶堆保留字节数最大的 want 条 */
struct topscan {
    uint32_t seq;              /* 0 表示没有 */
    uint32_t want;
    int32_t  cursor;
    uint32_t nheap;
    uint64_t scanned;
    struct {
        uint64_t       bytes;
        int32_t        idx;
        struct df_fkey key;
    } heap[DF_FLOWQ_MAX];
};

struct df_worker {
    unsigned            id;
    int                 socket;
    struct df_shared   *sh;
    struct df_trace_rec *trace;        /* 探测 worker 处理报文时的追踪记录，平时为 NULL */
    struct df_flow_tbl *ft;
    struct rte_mempool *mp;
    struct rte_mempool *mp_big;
    struct rte_ring    *nf_ring;
    struct rte_ring    *cmd_ring;
    uint16_t            txq[DF_MAX_PORTS];
    df_tx_fn            tx_fn;
    void               *tx_ctx;
    uint8_t             manual_time;
    uint8_t             probe;
    uint32_t            now;           /* 进程启动后的秒数 */
    uint64_t            unix_base_ms;  /* now = 0 时的 UNIX 毫秒 */
    uint64_t            tsc_hz, tsc0, next_flush_tsc;
    uint64_t            sample_ctr;
    struct df_reasm    *reasm_free;
    void               *reasm_mem;
    struct df_wstats    st;
    struct txbuf        tx[DF_MAX_PORTS];
    struct sc_ent       sc[SC_SIZE];
    struct frag_ent     frag[FRAG_SIZE];
    /* 以下只在处理控制命令时访问 */
    struct df_flowq    *flowq;         /* 流查询应答区（常驻） */
    struct topscan      top;
};

/* 每包处理上下文 */
struct pctx {
    struct rte_mbuf    *m;
    struct df_pkt_meta *pm;
    const uint8_t      *d;
    const struct df_key5 *k;
    struct df_flow     *f;
    int32_t             fidx;
    uint16_t            len;
    uint16_t            in_port;
    uint8_t             dir;
    uint8_t             swapped;
    uint8_t             flowable;
    uint8_t             natoms;
    uint32_t            best[DF_MAX_USER];
    uint32_t            bprio[DF_MAX_USER];
    uint32_t            atoms[MAX_ATOMS];
    struct df_key5      kfix;
    struct df_fkey      fk;
};

static void on_flow_expire(struct df_flow_tbl *t, struct df_flow *f, void *ctx);

unsigned df_mbuf_priv_size(void)
{
    return RTE_ALIGN((unsigned)sizeof(struct df_mbuf_priv), RTE_MBUF_PRIV_ALIGN);
}

static uint64_t unix_ms_now(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000 + (uint64_t)tv.tv_usec / 1000;
}

struct df_worker *df_worker_create(struct df_shared *sh, const struct df_worker_cfg *c,
                                   struct df_err *e)
{
    struct df_worker *w = rte_zmalloc_socket("df_worker", sizeof(*w), 64, c->socket);
    char name[64];

    if (w == NULL) {
        DF_ERRF(e, "out of memory for worker");
        return NULL;
    }
    w->id = c->id;
    w->socket = c->socket;
    w->sh = sh;
    w->mp = c->mp;
    w->mp_big = c->mp_big;
    w->tx_fn = c->tx_fn;
    w->tx_ctx = c->tx_ctx;
    w->manual_time = c->manual_time;
    w->probe = c->probe != 0;
    memcpy(w->txq, c->txq, sizeof(w->txq));
    w->tsc_hz = rte_get_tsc_hz();
    w->tsc0 = rte_rdtsc();
    w->unix_base_ms = unix_ms_now();

    snprintf(name, sizeof(name), "df_flow_%u", c->id);
    w->ft = df_flow_create(name, c->flow_capacity, c->socket, e);
    if (w->ft == NULL)
        goto fail;
    df_flow_set_expire_cb(w->ft, on_flow_expire, w);
    if (c->nf_ring_size && !w->probe) {
        snprintf(name, sizeof(name), "df_nf_%u", c->id);
        w->nf_ring = rte_ring_create_elem(name, sizeof(struct df_flowrec), c->nf_ring_size,
                                          c->socket, RING_F_SP_ENQ | RING_F_SC_DEQ);
        if (w->nf_ring == NULL) {
            DF_ERRF(e, "netflow ring create failed");
            goto fail;
        }
    }
    snprintf(name, sizeof(name), "df_cmd_%u", c->id);
    w->cmd_ring = rte_ring_create_elem(name, sizeof(struct df_cmd), 1024, c->socket,
                                       RING_F_SC_DEQ);
    if (w->cmd_ring == NULL) {
        DF_ERRF(e, "command ring create failed");
        goto fail;
    }
    w->flowq = rte_zmalloc_socket("df_flowq", sizeof(*w->flowq), 64, c->socket);
    if (w->flowq == NULL) {
        DF_ERRF(e, "out of memory for the flow query area");
        goto fail;
    }
    if (c->reasm_bufs) {
        struct df_reasm *r;
        w->reasm_mem = rte_zmalloc_socket("df_reasm", sizeof(*r) * c->reasm_bufs, 64, c->socket);
        if (w->reasm_mem == NULL) {
            DF_ERRF(e, "out of memory for reassembly buffers");
            goto fail;
        }
        r = w->reasm_mem;
        for (uint32_t i = 0; i < c->reasm_bufs; i++) {
            r[i].next = w->reasm_free;
            w->reasm_free = &r[i];
        }
    }
    return w;
fail:
    df_worker_free(w);
    return NULL;
}

void df_worker_free(struct df_worker *w)
{
    if (w == NULL)
        return;
    df_flow_free(w->ft);
    rte_ring_free(w->nf_ring);
    rte_ring_free(w->cmd_ring);
    rte_free(w->reasm_mem);
    rte_free(w->flowq);
    rte_free(w);
}

const struct df_wstats *df_worker_stats(const struct df_worker *w) { return &w->st; }
struct rte_ring *df_worker_nf_ring(struct df_worker *w) { return w->nf_ring; }
struct df_flow_tbl *df_worker_flows(struct df_worker *w) { return w->ft; }
struct df_flowq *df_worker_flowq(struct df_worker *w) { return w->flowq; }
uint32_t df_worker_now(const struct df_worker *w) { return w->now; }
uint64_t df_worker_unix_ms(const struct df_worker *w, uint32_t rel)
{
    return w->unix_base_ms + (uint64_t)rel * 1000;
}

int df_worker_cmd(struct df_worker *w, const struct df_cmd *c)
{
    return rte_ring_mp_enqueue_elem(w->cmd_ring, (void *)(uintptr_t)c, sizeof(*c));
}

/* ---------------- 规则命中统计缓存 ---------------- */

static void sc_flush_ent(struct df_worker *w, struct sc_ent *e)
{
    struct df_rule_cnt *c;
    const struct df_rule_meta *mt;

    if (e->ridx == 0 || e->pkts == 0)
        return;
    if (DF_UNLIKELY(w->probe)) {   /* 探测 worker 不改共享的命中统计 */
        e->pkts = 0;
        e->bytes = 0;
        return;
    }
    mt = df_meta(w->sh, e->ridx);
    if (__atomic_load_n(&mt->inc, __ATOMIC_ACQUIRE) != e->inc ||
        !(__atomic_load_n(&mt->flags, __ATOMIC_ACQUIRE) & DF_RMF_ACTIVE)) {
        e->pkts = 0;           /* 规则已删除或下标已复用：丢弃 */
        e->bytes = 0;
        return;
    }
    c = &w->sh->u[df_ridx_user(e->ridx)].cnt[df_ridx_local(e->ridx)];
    __atomic_fetch_add(&c->pkts, e->pkts, __ATOMIC_RELAXED);
    __atomic_fetch_add(&c->bytes, e->bytes, __ATOMIC_RELAXED);
    __atomic_store_n(&c->last_ts, (uint32_t)((w->unix_base_ms / 1000) + w->now), __ATOMIC_RELAXED);
    e->pkts = 0;
    e->bytes = 0;
}

static inline void sc_count(struct df_worker *w, uint32_t ridx, uint16_t inc, uint32_t len)
{
    struct sc_ent *e = &w->sc[(ridx * 0x9E3779B1u) >> (32 - SC_BITS)];

    if (e->ridx != ridx || e->inc != inc) {
        sc_flush_ent(w, e);
        e->ridx = ridx;
        e->inc = inc;
    }
    e->pkts++;
    e->bytes += len;
}

void df_worker_account(struct df_worker *w, uint64_t busy, uint64_t total)
{
    w->st.cyc_busy += busy;
    w->st.cyc_total += total;
}

void df_worker_stats_flush(struct df_worker *w)
{
    for (unsigned i = 0; i < SC_SIZE; i++)
        sc_flush_ent(w, &w->sc[i]);
}

/* ---------------- NetFlow 记录 ---------------- */

static void nf_emit(struct df_worker *w, struct df_flow *f)
{
    for (int d = 0; d < 2; d++) {
        struct df_flowrec r;
        uint64_t pk = f->pkts[d] - f->exp_pkts[d];
        int a_is_src;

        if (pk == 0)
            continue;
        memset(&r, 0, sizeof(r));
        r.family = f->key.family;
        r.proto = f->key.proto;
        r.tcp_flags = f->tcp_flags[d];
        r.in_port = f->in_port;
        /* 方向 0 = 发起方 -> 响应方；init_swapped 表示发起方在 key 的 b 侧 */
        a_is_src = (d == 0) != (f->init_swapped != 0);
        memcpy(r.sip, a_is_src ? f->key.a : f->key.b, 16);
        memcpy(r.dip, a_is_src ? f->key.b : f->key.a, 16);
        r.sport = a_is_src ? f->key.pa : f->key.pb;
        r.dport = a_is_src ? f->key.pb : f->key.pa;
        r.pkts = pk;
        r.bytes = f->bytes[d] - f->exp_bytes[d];
        r.first_ms = df_worker_unix_ms(w, f->export_ts > f->first_ts ? f->export_ts : f->first_ts);
        r.last_ms = df_worker_unix_ms(w, f->last_ts);
        if (rte_ring_sp_enqueue_elem(w->nf_ring, &r, sizeof(r)) == 0)
            w->st.nf_records++;
        else
            w->st.nf_drops++;
        f->exp_pkts[d] = f->pkts[d];
        f->exp_bytes[d] = f->bytes[d];
    }
    f->export_ts = w->now;
}

static void reasm_put(struct df_worker *w, struct df_flow *f)
{
    if (f->reasm) {
        f->reasm->next = w->reasm_free;
        w->reasm_free = f->reasm;
        f->reasm = NULL;
    }
}

static void on_flow_expire(struct df_flow_tbl *t, struct df_flow *f, void *ctx)
{
    struct df_worker *w = ctx;
    (void)t;
    if (w->nf_ring && w->sh->nf_active_timeout)
        nf_emit(w, f);
    reasm_put(w, f);
    w->st.flows_expired++;
}

/* ---------------- 时间、老化、命令 ---------------- */

void df_worker_set_time(struct df_worker *w, uint32_t now_sec) { w->now = now_sec; }

/* 控制线程还在等这个序号的应答吗（超时放弃或发了新请求时不再写应答区） */
static int flowq_wanted(const struct df_worker *w, uint32_t seq)
{
    return seq != 0 && __atomic_load_n(&w->flowq->req, __ATOMIC_ACQUIRE) == seq;
}

static void flowq_publish(struct df_worker *w, uint32_t seq, uint32_t n, uint64_t scanned)
{
    w->flowq->n = n;
    w->flowq->now = w->now;
    w->flowq->scanned = scanned;
    __atomic_store_n(&w->flowq->done, seq, __ATOMIC_RELEASE);
}

static void flow_query(struct df_worker *w, const struct df_cmd *c)
{
    const struct df_fkey *kp = &c->key;
    uint32_t n = 0;
    int32_t i;

    if (!flowq_wanted(w, c->seq))
        return;
    df_flow_lookup_bulk(w->ft, &kp, 1, &i);
    if (i >= 0) {
        w->flowq->ent[0] = *df_flow_at(w->ft, i);
        n = 1;
    }
    flowq_publish(w, c->seq, n, 0);
}

static inline uint64_t flow_bytes(const struct df_flow *f)
{
    return f->bytes[0] + f->bytes[1];
}

static void top_sift_down(struct topscan *t, uint32_t i)
{
    for (;;) {
        uint32_t l = 2 * i + 1, m = i;
        if (l < t->nheap && t->heap[l].bytes < t->heap[m].bytes)
            m = l;
        if (l + 1 < t->nheap && t->heap[l + 1].bytes < t->heap[m].bytes)
            m = l + 1;
        if (m == i)
            return;
        RTE_SWAP(t->heap[i], t->heap[m]);
        i = m;
    }
}

static void top_push(struct topscan *t, int32_t idx, const struct df_flow *f)
{
    uint64_t b = flow_bytes(f);
    uint32_t i;

    if (t->nheap < t->want) {
        i = t->nheap++;
        t->heap[i].bytes = b;
        t->heap[i].idx = idx;
        t->heap[i].key = f->key;
        while (i && t->heap[(i - 1) / 2].bytes > t->heap[i].bytes) {
            RTE_SWAP(t->heap[i], t->heap[(i - 1) / 2]);
            i = (i - 1) / 2;
        }
        return;
    }
    if (t->want == 0 || b <= t->heap[0].bytes)
        return;
    t->heap[0].bytes = b;
    t->heap[0].idx = idx;
    t->heap[0].key = f->key;
    top_sift_down(t, 0);
}

/* 扫描完：按字节数从大到小把流表项拷进应答区（期间已结束或下标被复用的流跳过） */
static void top_finish(struct df_worker *w)
{
    struct topscan *t = &w->top;
    uint32_t n = 0, cnt = t->nheap;

    if (flowq_wanted(w, t->seq)) {
        while (t->nheap) {
            uint32_t k = --t->nheap;
            RTE_SWAP(t->heap[0], t->heap[k]);   /* 最小的换到末尾 */
            top_sift_down(t, 0);
        }
        /* 现在 heap[] 按字节数从大到小 */
        for (uint32_t k = 0; k < cnt; k++) {
            int32_t idx = t->heap[k].idx;
            const struct df_flow *f;
            if (idx < 0 || df_flow_next(w->ft, idx - 1) != idx)
                continue;
            f = df_flow_at(w->ft, idx);
            if (memcmp(&f->key, &t->heap[k].key, sizeof(f->key)) != 0)
                continue;
            w->flowq->ent[n++] = *f;
        }
        flowq_publish(w, t->seq, n, t->scanned);
    }
    t->seq = 0;
}

static void top_step(struct df_worker *w, uint32_t budget)
{
    struct topscan *t = &w->top;

    if (!flowq_wanted(w, t->seq)) {       /* 控制线程已放弃 */
        t->seq = 0;
        return;
    }
    while (budget--) {
        int32_t i = df_flow_next(w->ft, t->cursor);
        if (i < 0) {
            top_finish(w);
            return;
        }
        t->cursor = i;
        t->scanned++;
        top_push(t, i, df_flow_at(w->ft, i));
    }
}

static void top_start(struct df_worker *w, const struct df_cmd *c)
{
    struct topscan *t = &w->top;

    if (!flowq_wanted(w, c->seq))
        return;
    t->seq = c->seq;
    t->want = c->arg < DF_FLOWQ_MAX ? c->arg : DF_FLOWQ_MAX;
    t->cursor = -1;
    t->nheap = 0;
    t->scanned = 0;
    for (uint32_t k = 0; k < DF_FLOWQ_MAX; k++)
        t->heap[k].idx = -1;
}

static void do_cmds(struct df_worker *w)
{
    struct df_cmd c;

    while (rte_ring_sc_dequeue_elem(w->cmd_ring, &c, sizeof(c)) == 0) {
        if (c.op == DF_CMD_FLOW_QUERY) {
            flow_query(w, &c);
            continue;
        }
        if (c.op == DF_CMD_FLOW_TOP) {
            top_start(w, &c);
            continue;
        }
        if (c.op == DF_CMD_DYN_DEL && c.user < DF_MAX_USER) {
            const struct df_fkey *kp = &c.key;
            int32_t i;
            df_flow_lookup_bulk(w->ft, &kp, 1, &i);
            if (i >= 0)
                df_flow_at(w->ft, i)->dyn[c.user] = 0;
        } else if (c.op == DF_CMD_DYN_CLEAR_USER || c.op == DF_CMD_FLOW_CLEAR) {
            for (int32_t i = df_flow_next(w->ft, -1); i >= 0; i = df_flow_next(w->ft, i)) {
                if (c.op == DF_CMD_FLOW_CLEAR)
                    df_flow_delete(w->ft, i);
                else if (c.user < DF_MAX_USER &&
                         (c.arg == 0 || df_meta(w->sh, df_flow_at(w->ft, i)->dyn[c.user])->rule_id == c.arg))
                    df_flow_at(w->ft, i)->dyn[c.user] = 0;
            }
        }
    }
}

void df_worker_tick(struct df_worker *w)
{
    uint64_t tsc = rte_rdtsc();

    if (!w->manual_time)
        w->now = (uint32_t)((tsc - w->tsc0) / w->tsc_hz);
    df_flow_age(w->ft, w->now, 64);
    if (tsc >= w->next_flush_tsc) {
        /* 每 100ms 把统计缓存写回、处理命令 */
        df_worker_stats_flush(w);
        do_cmds(w);
        w->next_flush_tsc = tsc + w->tsc_hz / 10;
    }
    if (DF_UNLIKELY(w->top.seq != 0))
        top_step(w, TOP_BUDGET);
}

void df_worker_cmd_poll(struct df_worker *w)
{
    do_cmds(w);
    while (w->top.seq != 0)
        top_step(w, UINT32_MAX);
}

void df_worker_set_trace(struct df_worker *w, struct df_trace_rec *t)
{
    w->trace = w->probe ? t : NULL;
}

void df_worker_probe_reset(struct df_worker *w)
{
    for (int32_t i = df_flow_next(w->ft, -1); i >= 0; i = df_flow_next(w->ft, i))
        df_flow_delete(w->ft, i);
    memset(w->frag, 0, sizeof(w->frag));
    memset(w->sc, 0, sizeof(w->sc));
    w->sample_ctr = 0;
    w->top.seq = 0;
}

/* ---------------- 发送 ---------------- */

static void tx_flush_port(struct df_worker *w, uint16_t port)
{
    struct txbuf *b = &w->tx[port];
    uint16_t sent;

    if (b->n == 0)
        return;
    if (w->tx_fn)
        sent = w->tx_fn(w->tx_ctx, port, b->m, b->n);
    else
        sent = rte_eth_tx_burst(w->sh->port_id[port], w->txq[port], b->m, b->n);
    for (uint16_t i = 0; i < sent; i++)
        w->st.tx_bytes += b->m[i]->pkt_len;
    w->st.tx_pkts += sent;
    w->st.tx_port[port] += sent;
    if (sent < b->n) {
        w->st.drop_tx += b->n - sent;
        rte_pktmbuf_free_bulk(b->m + sent, b->n - sent);
    }
    b->n = 0;
}

void df_worker_flush(struct df_worker *w)
{
    for (uint16_t p = 0; p < w->sh->nports; p++)
        tx_flush_port(w, p);
}

static void tx_one(struct df_worker *w, uint16_t port, struct rte_mbuf *m)
{
    struct txbuf *b = &w->tx[port];

    b->m[b->n++] = m;
    if (b->n == BURST_MAX)
        tx_flush_port(w, port);
}

/* ---------------- 追踪记录（只有探测 worker 挂了记录区时调用） ---------------- */

static void __attribute__((noinline, cold)) tr_cand(struct df_worker *w, uint32_t ridx, uint8_t src)
{
    unsigned u = df_ridx_user(ridx);
    struct df_trace_user *tu;

    if (!df_ridx_valid(ridx) || u >= DF_MAX_USER)
        return;
    tu = &w->trace->u[u];
    for (unsigned i = 0; i < tu->ncand; i++)
        if (tu->cand[i] == ridx)
            return;                    /* 同一条规则只记第一次（来源以第一次为准） */
    if (tu->ncand < DF_TRACE_CAND) {
        tu->cand[tu->ncand] = ridx;
        tu->src[tu->ncand++] = src;
    } else if (tu->cand_lost < 255) {
        tu->cand_lost++;
    }
}

#define TR_CAND(w, ridx, src) do { if (DF_UNLIKELY((w)->trace != NULL)) tr_cand((w), (ridx), (src)); } while (0)
#define TR_RES(w, uu, r) do { if (DF_UNLIKELY((w)->trace != NULL)) (w)->trace->u[(uu)].result = (r); } while (0)

/* ---------------- 候选规则 ---------------- */

static inline int meta_live(const struct df_rule_meta *mt)
{
    return (mt->flags & DF_RMF_ACTIVE) != 0;
}

static inline void cand(struct df_worker *w, struct pctx *p, uint32_t ridx, uint8_t src)
{
    unsigned u = df_ridx_user(ridx);
    const struct df_rule_meta *mt;

    if (!df_ridx_valid(ridx) || u >= DF_MAX_USER)
        return;
    mt = &w->sh->u[u].meta[df_ridx_local(ridx)];
    if (!meta_live(mt))
        return;
    TR_CAND(w, ridx, src);
    if (w->sh->stats_all_hits)
        sc_count(w, ridx, mt->inc, p->len);
    if (mt->prio < p->bprio[u]) {
        p->bprio[u] = mt->prio;
        p->best[u] = ridx;
    }
}

/* 两个候选取优先级高的（头部规则缓存用） */
static inline uint32_t better(const struct df_shared *sh, uint32_t a, uint32_t b)
{
    if (!df_ridx_valid(a))
        return b;
    if (!df_ridx_valid(b))
        return a;
    return df_meta(sh, b)->prio < df_meta(sh, a)->prio ? b : a;
}

static void add_atom(struct pctx *p, uint32_t ridx)
{
    for (unsigned i = 0; i < p->natoms; i++)
        if (p->atoms[i] == ridx)
            return;
    if (p->natoms < MAX_ATOMS)
        p->atoms[p->natoms++] = ridx;
}

/* ---------------- 关键字 ---------------- */

struct kwctx {
    struct df_worker *w;
    struct pctx *p;
    uint8_t inner;
};

static int kw_hit(uint32_t ridx, const void *opaque, void *c)
{
    struct kwctx *k = c;
    struct df_worker *w = k->w;
    struct pctx *p = k->p;
    unsigned u = df_ridx_user(ridx);
    const struct df_rule_meta *mt;
    const struct df_kw_spec *spec = opaque;

    if (u >= w->sh->nusers || !w->sh->u[u].enabled)
        return 0;
    mt = &w->sh->u[u].meta[df_ridx_local(ridx)];
    if (!meta_live(mt))
        return 0;
    w->st.kw_hits++;
    if (spec && spec->has_filter && !df_mask_match(&spec->filter, p->pm, k->inner, p->d))
        return 0;
    if (mt->type == DF_RT_ATOM) {
        add_atom(p, ridx);
        return 0;
    }
    cand(w, p, ridx, DF_TS_KW);
    if (p->f) {
        const struct df_action *a = &w->sh->u[u].act[mt->action];
        if (a->flags & DF_AF_BIND_DYN) {
            if (DF_UNLIKELY(w->trace != NULL))
                w->trace->u[u].dyn_bind = ridx;
            if (p->f->dyn[u] != ridx)
                w->st.dyn_binds++;
            p->f->dyn[u] = ridx;
            p->f->dyn_inc[u] = mt->inc;
            p->f->dyn_exp[u] = w->now + (a->dyn_timeout ? a->dyn_timeout : w->sh->dyn_default_timeout);
        }
    }
    return 0;
}

static void kw_scan(struct df_worker *w, const struct df_rt *rt, struct pctx *p, int inner,
                    uint16_t poff, uint16_t plen)
{
    const struct df_pkt_meta *pm = p->pm;
    uint8_t bufs = df_kw_bufs(rt->kw);
    uint32_t l3end = inner ? pm->inner_l3_end : pm->outer_l3_end;
    struct kwctx kc = {w, p, (uint8_t)inner};

    if (l3end == 0 || l3end > p->len)
        l3end = p->len;
    w->st.kw_scans++;
    for (unsigned b = 0; b < DF_KW_NBUF; b++) {
        uint32_t start, end = l3end;

        if (!(bufs & (1u << b)))
            continue;
        switch (b) {
        case DF_KB_L2:
            start = 0;
            if (pm->outer_l3 != DF_IDX_NONE && pm->outer_l3_end <= p->len)
                end = pm->outer_l3_end;
            break;
        case DF_KB_L3:
            start = df_match_l3_off(pm, inner);
            break;
        case DF_KB_L4:
            start = df_match_l4_off(pm, inner);
            break;
        default:
            start = poff;
            end = (uint32_t)poff + plen;
            break;
        }
        if (start >= end || end > p->len)
            continue;
        if (w->sh->kw_max_bytes && end - start > w->sh->kw_max_bytes)
            end = start + w->sh->kw_max_bytes;
        df_kw_scan(rt->kw, w->id, b, p->d + start, end - start, kw_hit, &kc);
    }
}

/* ---------------- HOST / URL / SNI ---------------- */

struct infoctx {
    struct df_worker *w;
    struct df_flow *f;
};

static void info_hit(uint32_t ridx, void *c)
{
    struct infoctx *ic = c;
    struct df_worker *w = ic->w;
    struct df_flow *f = ic->f;
    unsigned u = df_ridx_user(ridx);
    const struct df_rule_meta *mt;

    if (u >= w->sh->nusers || !w->sh->u[u].enabled)
        return;
    mt = &w->sh->u[u].meta[df_ridx_local(ridx)];
    if (!meta_live(mt))
        return;
    if (mt->type == DF_RT_ATOM) {
        for (unsigned i = 0; i < f->ninfo_atoms; i++)
            if (f->info_atoms[i] == ridx)
                return;
        if (f->ninfo_atoms < DF_FLOW_INFO_ATOMS)
            f->info_atoms[f->ninfo_atoms++] = ridx;
        return;
    }
    TR_CAND(w, ridx, DF_TS_INFO);
    if (!df_ridx_valid(f->info_best[u]) || mt->prio < df_meta(w->sh, f->info_best[u])->prio) {
        f->info_best[u] = ridx;
        f->info_inc[u] = mt->inc;
    }
}

static void info_inspect(struct df_worker *w, const struct df_rt *rt, struct pctx *p, int inner,
                         uint16_t poff, uint16_t plen)
{
    struct df_flow *f = p->f;
    const uint8_t *buf = p->d + poff;
    uint32_t blen = plen, seq = 0, need = 0;
    uint8_t l4 = inner ? p->pm->inner_l4 : p->pm->outer_l4;
    int tcp = l4 != DF_IDX_NONE && p->pm->hdr[l4].type == DF_HDR_TCP;
    struct infoctx ic = {w, f};
    int r = DF_PX_NONE, is_http;

    if (tcp)
        seq = df_rd32(p->d + p->pm->hdr[l4].off + 4);
    if (f->reasm) {
        struct df_reasm *ra = f->reasm;
        if (seq != ra->next_seq) {
            if ((int32_t)(seq + plen - ra->next_seq) <= 0)
                return;            /* 重传 */
            w->st.reasm_fail++;    /* 乱序或丢包：放弃 */
            reasm_put(w, f);
            f->info_state = DF_INFO_DONE;
            return;
        }
        if (plen > REASM_MAX - ra->len)
            plen = (uint16_t)(REASM_MAX - ra->len);
        memcpy(ra->data + ra->len, buf, plen);
        ra->len += plen;
        ra->next_seq += plen;
        buf = ra->data;
        blen = ra->len;
    }
    f->info_pkts++;

    is_http = df_http_is_method(buf, blen) != 0;
    if (is_http) {
        struct df_http_info hi;
        r = df_http_parse(buf, blen, &hi);
        if (r == DF_PX_FOUND) {
            df_info_match_name(rt->info, DF_IK_HOST, hi.host, hi.host_len, info_hit, &ic);
            df_info_match_url(rt->info, w->id, hi.url, hi.url_len, info_hit, &ic);
        }
    } else if (df_tls_is_handshake(buf, blen)) {
        char sni[DF_HOST_MAX + 1];
        uint16_t sl;
        r = df_tls_sni(buf, blen, sni, &sl, &need);
        if (r == DF_PX_FOUND)
            df_info_match_name(rt->info, DF_IK_SNI, sni, sl, info_hit, &ic);
        if (r == DF_PX_MORE && need > REASM_MAX)
            r = DF_PX_NONE;
    }

    if (r == DF_PX_FOUND) {
        w->st.info_found++;
        f->info_state = DF_INFO_DONE;
        reasm_put(w, f);
        return;
    }
    if (r == DF_PX_MORE && tcp && f->info_pkts < w->sh->info_max_pkts) {
        if (f->reasm == NULL) {
            struct df_reasm *ra = w->reasm_free;
            /*
             * 单个报文的载荷已经超过拼接缓存（巨帧）时拼接也帮不上忙，直接放弃；
             * 绝不能把超过 REASM_MAX 的载荷拷进缓存。
             */
            if (ra == NULL || plen >= REASM_MAX) {
                w->st.reasm_fail++;
                f->info_state = DF_INFO_DONE;
                return;
            }
            w->reasm_free = ra->next;
            ra->len = plen;
            memcpy(ra->data, buf, plen);
            ra->next_seq = seq + plen;
            f->reasm = ra;
            w->st.reasm_used++;
        } else if (f->reasm->len >= REASM_MAX) {
            w->st.reasm_fail++;
            reasm_put(w, f);
            f->info_state = DF_INFO_DONE;
        }
        return;
    }
    /* 不是 HTTP/TLS：再看几个报文（可能中途接入或者先看到服务端数据） */
    reasm_put(w, f);
    if (r == DF_PX_MORE || f->info_pkts >= w->sh->info_max_pkts)
        f->info_state = DF_INFO_DONE;
}

/* ---------------- 组合规则 ---------------- */

struct comboctx {
    struct df_worker *w;
    struct pctx *p;
};

static void combo_hit(uint32_t ridx, void *c)
{
    struct comboctx *cc = c;
    unsigned u = df_ridx_user(ridx);

    if (u < cc->w->sh->nusers && cc->w->sh->u[u].enabled)
        cand(cc->w, cc->p, ridx, DF_TS_COMBO);
}

/* ---------------- 分片 ---------------- */

static uint64_t frag_fp(const struct df_key5 *k, uint32_t id)
{
    uint8_t b[40];
    unsigned alen = k->family == DF_AF_V6 ? 16 : 4;

    memcpy(b, k->sip, alen);
    memcpy(b + alen, k->dip, alen);
    b[2 * alen] = k->proto;
    memcpy(b + 2 * alen + 1, &id, 4);
    return df_hash64(b, 2 * alen + 5, 0x66726167) | 1;
}

static const struct df_key5 *frag_fix(struct df_worker *w, struct pctx *p, const struct df_key5 *k)
{
    const struct df_pkt_meta *pm = p->pm;
    uint64_t fp = frag_fp(k, pm->frag_id);
    struct frag_ent *e = &w->frag[fp & (FRAG_SIZE - 1)];

    if (pm->frag & DF_FRAG_FIRST) {
        e->fp = fp;
        e->ts = w->now;
        e->sport = k->sport;
        e->dport = k->dport;
        return k;
    }
    if (e->fp == fp && w->now - e->ts <= FRAG_TTL) {
        p->kfix = *k;
        p->kfix.sport = e->sport;
        p->kfix.dport = e->dport;
        w->st.frag_restored++;
        return &p->kfix;
    }
    w->st.frag_unknown++;
    return k;
}

/* ---------------- 主流程 ---------------- */

static int fits(struct rte_mempool *mp, uint32_t len)
{
    return mp != NULL && len <= (uint32_t)(rte_pktmbuf_data_room_size(mp) - RTE_PKTMBUF_HEADROOM);
}

/* 多段报文拷贝成单段（解析、匹配、改写都要求报文连续） */
static int linearize(struct df_worker *w, struct pctx *p)
{
    struct rte_mbuf *m = p->m, *n;
    struct rte_mempool *mp;

    if (m->nb_segs == 1)
        return 0;
    mp = fits(w->mp, rte_pktmbuf_pkt_len(m)) ? w->mp : fits(w->mp_big, rte_pktmbuf_pkt_len(m)) ? w->mp_big : NULL;
    if (mp == NULL) {
        w->st.drop_jumbo++;
        return -1;
    }
    n = rte_pktmbuf_copy(m, mp, 0, UINT32_MAX);
    if (n == NULL || n->nb_segs != 1) {
        rte_pktmbuf_free(n);
        w->st.drop_nombuf++;
        return -1;
    }
    memcpy(rte_mbuf_to_priv(n), rte_mbuf_to_priv(m), sizeof(struct df_mbuf_priv));
    rte_pktmbuf_free(m);
    p->m = n;
    return 0;
}

static uint32_t flow_timeout(const struct df_shared *sh, const struct df_flow *f, uint8_t proto)
{
    if (proto != 6)
        return sh->udp_timeout;
    if ((f->tcp_state & DF_TCP_RST) || (f->tcp_state & (DF_TCP_FIN0 | DF_TCP_FIN1)) == (DF_TCP_FIN0 | DF_TCP_FIN1))
        return sh->tcp_close_timeout;
    return sh->tcp_timeout;
}

static void flow_update(struct df_worker *w, struct pctx *p)
{
    struct df_flow *f = p->f;
    uint8_t tf = df_match_tcpf(p->pm, w->sh->match_inner);

    f->pkts[p->dir]++;
    f->bytes[p->dir] += p->len;
    f->last_ts = w->now;
    if (p->k->proto == 6) {
        f->tcp_flags[p->dir] |= tf;
        if (tf & 0x04)
            f->tcp_state |= DF_TCP_RST;
        if (tf & 0x01)
            f->tcp_state |= p->dir ? DF_TCP_FIN1 : DF_TCP_FIN0;
        if (tf & 0x02)
            f->tcp_state |= DF_TCP_SYN;
    }
    df_flow_set_expire(w->ft, p->fidx, w->now + flow_timeout(w->sh, f, p->k->proto));
    if (w->sh->nf_active_timeout && w->nf_ring && w->now - f->export_ts >= w->sh->nf_active_timeout)
        nf_emit(w, f);
}

static void flow_stage(struct df_worker *w, struct pctx *P, uint16_t n)
{
    const struct df_fkey *keys[BURST_MAX];
    int32_t pos[BURST_MAX];
    uint16_t idx[BURST_MAX], nk = 0;

    for (uint16_t i = 0; i < n; i++)
        if (P[i].flowable) {
            keys[nk] = &P[i].fk;
            idx[nk++] = i;
        }
    if (nk == 0)
        return;
    df_flow_lookup_bulk(w->ft, keys, nk, pos);
    for (uint16_t j = 0; j < nk; j++) {
        struct pctx *p = &P[idx[j]];
        int created = 0;
        int32_t fi = pos[j];

        if (fi < 0) {
            fi = df_flow_get_or_add(w->ft, &p->fk, w->now, &created);
            if (fi < 0 && w->sh->flow_evict && df_flow_evict_one(w->ft, w->now) == 0) {
                w->st.flows_evicted++;
                fi = df_flow_get_or_add(w->ft, &p->fk, w->now, &created);
            }
            if (fi < 0) {
                w->st.flows_full++;
                if (DF_UNLIKELY(w->trace != NULL))
                    w->trace->flow = 3;
                continue;
            }
        }
        p->fidx = fi;
        p->f = df_flow_at(w->ft, fi);
        if (created) {
            p->f->init_swapped = p->swapped;
            p->f->sess_hash = df_fkey_hash(&p->fk);
            p->f->in_port = (uint8_t)p->in_port;
            w->st.flows_new++;
        }
        p->dir = p->swapped != p->f->init_swapped;
        if (DF_UNLIKELY(w->trace != NULL)) {
            w->trace->flow = created ? 1 : 2;
            w->trace->dir = p->dir;
        }
        flow_update(w, p);
    }
}

/*
 * 头部规则（精确五元组 + N4/N6 ACL）：结果按流按方向缓存。
 * 精确规则和 ACL 各有一个版本号（xgen / gen）：增删精确规则只让精确结果重查，ACL 结果不受影响。
 */
static void static_stage(struct df_worker *w, const struct df_rt *rt, const uint32_t *agen,
                         struct pctx *P, uint16_t n)
{
    struct df_shared *sh = w->sh;
    const struct df_key5 *keys[BURST_MAX];
    const struct df_xslot *xs[BURST_MAX];
    uint32_t sbest[BURST_MAX][DF_MAX_USER];   /* ACL 结果，按 ai[] 顺序 */
    uint32_t gen[DF_MAX_USER], xgen[DF_MAX_USER];
    uint8_t need_x[BURST_MAX], need_a[BURST_MAX];
    uint16_t xi[BURST_MAX], ai[BURST_MAX], nx = 0, na = 0;

    /* 先取版本号再查表：查表期间规则有变化时，缓存的版本号是旧的，下个报文会重新计算 */
    for (unsigned u = 0; u < sh->nusers; u++) {
        gen[u] = agen[u];   /* 在取 rt 之前读的，见 df_worker_process */
        xgen[u] = __atomic_load_n(&sh->u[u].xgen, __ATOMIC_ACQUIRE);
    }
    for (uint16_t i = 0; i < n; i++) {
        struct pctx *p = &P[i];

        need_x[i] = need_a[i] = 0;
        if (p->k->family == DF_AF_NONE)
            continue;
        for (unsigned u = 0; u < sh->nusers; u++) {
            if (!sh->u[u].enabled)
                continue;
            if (p->f && p->f->xgen[p->dir][u] == xgen[u])
                cand(w, p, p->f->xbest[p->dir][u], DF_TS_EXACT | DF_TS_CACHED);
            else
                need_x[i] |= (uint8_t)(1u << u);
            if (p->f && p->f->gen[p->dir][u] == gen[u])
                cand(w, p, p->f->best[p->dir][u], DF_TS_ACL | DF_TS_CACHED);
            else
                need_a[i] |= (uint8_t)(1u << u);
        }
        if (need_x[i]) {
            keys[nx] = p->k;
            xi[nx++] = i;
        }
        if (need_a[i])
            ai[na++] = i;
    }

    if (nx) {
        df_exact_lookup(sh->exact, keys, nx, xs);
        for (uint16_t j = 0; j < nx; j++) {
            struct pctx *p = &P[xi[j]];
            for (unsigned u = 0; u < sh->nusers; u++) {
                uint32_t x;
                if (!(need_x[xi[j]] & (1u << u)))
                    continue;
                x = xs[j] ? __atomic_load_n(&xs[j]->r[u], __ATOMIC_ACQUIRE) : 0;
                cand(w, p, x, DF_TS_EXACT);
                if (p->f) {
                    p->f->xbest[p->dir][u] = x;
                    p->f->xgen[p->dir][u] = xgen[u];
                }
            }
        }
    }
    if (na == 0)
        return;

    memset(sbest, 0, sizeof(sbest[0]) * na);
    for (unsigned u = 0; u < sh->nusers; u++) {
        for (unsigned kind = DF_ACL_N4; kind <= DF_ACL_N6; kind++) {
            const struct df_acl_set *set = rt->acl[u][kind];
            uint8_t in[BURST_MAX][DF_ACL_INBUF];
            const uint8_t *dp[BURST_MAX];
            uint32_t res[BURST_MAX];
            uint16_t map[BURST_MAX], m = 0;

            if (set == NULL)
                continue;
            for (uint16_t j = 0; j < na; j++) {
                struct pctx *p = &P[ai[j]];
                if (!(need_a[ai[j]] & (1u << u)) ||
                    p->k->family != (kind == DF_ACL_N4 ? DF_AF_V4 : DF_AF_V6))
                    continue;
                df_acl_fill(kind, p->pm, sh->match_inner, p->d, in[m]);
                if (p->k == &p->kfix) {   /* 分片补全了端口 */
                    df_wr16(in[m] + (kind == DF_ACL_N4 ? 12 : 36), p->k->sport);
                    df_wr16(in[m] + (kind == DF_ACL_N4 ? 14 : 38), p->k->dport);
                }
                dp[m] = in[m];
                map[m++] = j;
            }
            if (m == 0)
                continue;
            df_acl_classify(set, dp, res, m, sh->u[u].meta);
            for (uint16_t q = 0; q < m; q++) {
                /* 每个 ACL 集合（按地址族、分块）给出一条，追踪时都记下 */
                if (DF_UNLIKELY(w->trace != NULL) && df_ridx_valid(res[q]) &&
                    meta_live(&sh->u[u].meta[df_ridx_local(res[q])]))
                    tr_cand(w, res[q], DF_TS_ACL);
                sbest[map[q]][u] = better(sh, sbest[map[q]][u], res[q]);
            }
        }
    }
    for (uint16_t j = 0; j < na; j++) {
        struct pctx *p = &P[ai[j]];
        for (unsigned u = 0; u < sh->nusers; u++) {
            if (!(need_a[ai[j]] & (1u << u)))
                continue;
            cand(w, p, sbest[j][u], DF_TS_ACL);
            if (p->f) {
                p->f->best[p->dir][u] = sbest[j][u];
                p->f->gen[p->dir][u] = gen[u];
            }
        }
    }
}

/* 每包 ACL（W4/W6/L2） */
static void wide_stage(struct df_worker *w, const struct df_rt *rt, struct pctx *P, uint16_t n)
{
    struct df_shared *sh = w->sh;

    for (unsigned u = 0; u < sh->nusers; u++) {
        if (!sh->u[u].enabled || !(rt->acl_mask[u] & ((1u << DF_ACL_W4) | (1u << DF_ACL_W6) | (1u << DF_ACL_L2))))
            continue;
        for (unsigned kind = DF_ACL_W4; kind <= DF_ACL_L2; kind++) {
            const struct df_acl_set *set = rt->acl[u][kind];
            uint8_t want = kind == DF_ACL_W4 ? DF_AF_V4 : kind == DF_ACL_W6 ? DF_AF_V6 : DF_AF_NONE;
            uint8_t in[BURST_MAX][DF_ACL_INBUF];
            const uint8_t *dp[BURST_MAX];
            uint32_t res[BURST_MAX];
            uint16_t map[BURST_MAX], m = 0;

            if (set == NULL)
                continue;
            for (uint16_t i = 0; i < n; i++) {
                if (P[i].k->family != want || P[i].pm->nhdr == 0)
                    continue;
                df_acl_fill(kind, P[i].pm, sh->match_inner, P[i].d, in[m]);
                if (P[i].k == &P[i].kfix) {
                    df_wr16(in[m] + (kind == DF_ACL_W6 ? 36 : 12), P[i].k->sport);
                    df_wr16(in[m] + (kind == DF_ACL_W6 ? 38 : 14), P[i].k->dport);
                }
                dp[m] = in[m];
                map[m++] = i;
            }
            if (m == 0)
                continue;
            df_acl_classify(set, dp, res, m, sh->u[u].meta);
            for (uint16_t q = 0; q < m; q++)
                cand(w, &P[map[q]], res[q], DF_TS_ACL_WIDE);
        }
    }
}

static int pick_port(struct df_worker *w, const struct df_action *a, uint32_t h)
{
    const struct df_group *g;
    unsigned up = 0, k;
    uint16_t cand_ports[DF_MAX_GROUP_MEMBERS];

    if (!a->out_is_group)
        return a->out < w->sh->nports ? a->out : -1;
    if (a->out >= w->sh->ngroups)
        return -1;
    g = &w->sh->grp[a->out];
    for (k = 0; k < g->n; k++)
        if (w->sh->port_up[g->member[k]])
            cand_ports[up++] = g->member[k];
    if (up == 0)
        return -1;
    return cand_ports[h % up];
}

static void output_stage(struct df_worker *w, struct pctx *p, int inner, uint16_t poff, uint16_t plen)
{
    struct df_shared *sh = w->sh;
    struct { uint8_t user; uint16_t port; uint32_t ridx; const struct df_action *a; } out[MAX_OUT];
    unsigned nout = 0, any = 0;
    uint32_t h = p->f ? p->f->sess_hash : 0;
    uint8_t l4 = inner ? p->pm->inner_l4 : p->pm->outer_l4;
    int tcp = l4 != DF_IDX_NONE && p->pm->hdr[l4].type == DF_HDR_TCP;
    (void)poff;

    if (!p->f && p->k->family != DF_AF_NONE) {
        struct df_fkey fk;
        df_fkey_make(&fk, p->k);
        h = df_fkey_hash(&fk);
    }
    for (unsigned u = 0; u < sh->nusers; u++) {
        const struct df_user_sh *us = &sh->u[u];
        const struct df_action *a;
        uint32_t ridx = p->best[u];
        int port;

        if (!us->enabled) {
            TR_RES(w, u, DF_TR_DISABLED);
            continue;
        }
        if (df_ridx_valid(ridx)) {
            any = 1;
            if (!sh->stats_all_hits)
                sc_count(w, ridx, us->meta[df_ridx_local(ridx)].inc, p->len);
            a = &us->act[us->meta[df_ridx_local(ridx)].action];
        } else if (us->default_act) {
            a = &us->act[us->default_act];
        } else {
            TR_RES(w, u, DF_TR_NOMATCH);
            continue;
        }
        if (DF_UNLIKELY(w->trace != NULL)) {
            struct df_trace_user *tu = &w->trace->u[u];
            tu->best = ridx;
            tu->by_default = !df_ridx_valid(ridx);
            tu->action = (uint16_t)(a - us->act);
        }
        if (a->verdict != DF_V_FWD) {
            w->st.drop_rule++;
            TR_RES(w, u, DF_TR_DROP_RULE);
            continue;
        }
        if ((a->flags & DF_AF_DROP_TCP_NOPAYLOAD) && tcp && plen == 0) {
            w->st.drop_nopayload++;
            TR_RES(w, u, DF_TR_DROP_NOPAYLOAD);
            continue;
        }
        if (a->first_n && p->f && p->f->pkts[0] + p->f->pkts[1] > a->first_n) {
            w->st.drop_firstn++;
            TR_RES(w, u, DF_TR_DROP_FIRSTN);
            continue;
        }
        if (a->sample > 1) {
            int keep = (a->flags & DF_AF_SAMPLE_FLOW) ? (h % a->sample) == 0
                                                       : (++w->sample_ctr % a->sample) == 0;
            if (!keep) {
                w->st.drop_sample++;
                TR_RES(w, u, DF_TR_DROP_SAMPLE);
                continue;
            }
        }
        port = pick_port(w, a, h);
        if (port < 0) {
            w->st.drop_nogroup++;
            TR_RES(w, u, DF_TR_DROP_NOGROUP);
            continue;
        }
        out[nout].user = (uint8_t)u;
        out[nout].port = (uint16_t)port;
        out[nout].ridx = ridx;
        out[nout].a = a;
        nout++;
    }
    if (!any)
        w->st.nomatch++;
    if (nout == 0) {
        rte_pktmbuf_free(p->m);
        return;
    }
    for (unsigned j = 0; j < nout; j++) {
        struct rte_mbuf *m = p->m;
        struct df_out_ctx c;
        const struct df_action *a = out[j].a;

        if (j + 1 < nout) {
            m = rte_pktmbuf_copy(p->m, w->mp, 0, UINT32_MAX);
            if (m == NULL) {
                w->st.drop_nombuf++;
                TR_RES(w, out[j].user, DF_TR_DROP_NOMBUF);
                continue;
            }
            w->st.copies++;
        }
        c.dev_id = sh->dev_id;
        c.slot_id = sh->slot_id;
        c.in_port = p->in_port;
        c.rule_id = df_ridx_valid(out[j].ridx) ? df_meta(sh, out[j].ridx)->rule_id : 0;
        c.user = out[j].user;
        c.inner = (uint8_t)inner;
        c.orig_len = p->len;
        c.sess_hash = h;
        c.ts_sec = (uint32_t)(w->unix_base_ms / 1000 + w->now);
        c.oui = sh->sess_oui;
        if (a->strip || a->trunc || a->hdr_only || a->mark || a->encap || (a->flags & DF_AF_SESS_DMAC)) {
            const struct df_encap *en = a->encap ? &sh->u[out[j].user].encap[a->encap] : NULL;
            if (df_act_apply(m, p->pm, a, en, &c) < 0) {
                w->st.drop_action++;
                TR_RES(w, out[j].user, DF_TR_DROP_ACTION);
                rte_pktmbuf_free(m);
                continue;
            }
        }
        if (DF_UNLIKELY(w->trace != NULL)) {
            struct df_trace_user *tu = &w->trace->u[out[j].user];
            tu->result = DF_TR_FWD;
            tu->out_port = out[j].port;
            tu->out_len = rte_pktmbuf_pkt_len(m);
            memcpy(tu->out_head, rte_pktmbuf_mtod(m, const void *),
                   DF_MIN((uint32_t)DF_TRACE_HEAD, rte_pktmbuf_data_len(m)));
        }
        tx_one(w, out[j].port, m);
    }
}

void df_worker_process(struct df_worker *w, struct rte_mbuf **pkts, uint16_t n, uint16_t in_port)
{
    struct df_shared *sh = w->sh;
    uint32_t agen[DF_MAX_USER];
    const struct df_rt *rt;

    /*
     * 先读 ACL 版本号再读规则库指针：控制面先发布新规则库、后递增版本号，
     * 读到新版本号就一定能读到新规则库，不会把旧规则库查到的结果配上新版本号缓存到流上。
     */
    for (unsigned u = 0; u < DF_MAX_USER; u++)
        agen[u] = __atomic_load_n(&sh->u[u].gen, __ATOMIC_ACQUIRE);
    rt = __atomic_load_n(&sh->rt, __ATOMIC_ACQUIRE);
    int inner = sh->match_inner;
    struct pctx P[BURST_MAX];

    if (n > BURST_MAX) {
        df_worker_process(w, pkts, BURST_MAX, in_port);
        df_worker_process(w, pkts + BURST_MAX, (uint16_t)(n - BURST_MAX), in_port);
        return;
    }

    /* 1. 解析、选匹配层 key、生成流 key */
    for (uint16_t i = 0; i < n; i++) {
        struct pctx *p = &P[i];
        struct df_mbuf_priv *pv;

        if (i + 2 < n)
            rte_prefetch0(rte_pktmbuf_mtod(pkts[i + 2], void *));
        p->m = pkts[i];
        p->f = NULL;
        p->fidx = -1;
        p->natoms = 0;
        p->dir = 0;
        for (unsigned u = 0; u < DF_MAX_USER; u++) {
            p->best[u] = 0;
            p->bprio[u] = DF_PRIO_NONE;
        }
        w->st.rx_pkts++;
        w->st.rx_bytes += p->m->pkt_len;
        if (DF_UNLIKELY(linearize(w, p) < 0)) {
            rte_pktmbuf_free(p->m);
            p->m = NULL;
            p->pm = NULL;
            p->flowable = 0;
            continue;
        }
        pv = rte_mbuf_to_priv(p->m);
        p->pm = &pv->pm;
        p->d = rte_pktmbuf_mtod(p->m, const uint8_t *);
        p->len = p->m->data_len;
        if (pv->magic == DF_PRIV_PARSED) {
            pv->magic = 0;
            p->in_port = pv->in_port;
        } else {
            df_parse(p->d, p->len, &sh->pcfg, p->pm);
            p->in_port = in_port;
        }
        if (p->pm->anomaly)
            w->st.anomaly++;
        p->k = df_match_key(p->pm, inner);
        if ((p->pm->frag & DF_FRAG_IS_FRAG) && p->k->family != DF_AF_NONE)
            p->k = frag_fix(w, p, p->k);
        if (DF_UNLIKELY(w->trace != NULL)) {
            w->trace->parsed = 1;
            w->trace->pm = *p->pm;
            w->trace->key = *p->k;
        }
        p->flowable = (p->k->proto == 6 || p->k->proto == 17 || p->k->proto == 132) &&
                      p->k->family != DF_AF_NONE &&
                      ((p->pm->frag & (DF_FRAG_IS_FRAG | DF_FRAG_FIRST)) != DF_FRAG_IS_FRAG ||
                       p->k == &p->kfix);
        if (p->flowable)
            p->swapped = (uint8_t)df_fkey_make(&p->fk, p->k);
    }
    /* 去掉线性化失败的报文 */
    {
        uint16_t j = 0;
        for (uint16_t i = 0; i < n; i++)
            if (P[i].m != NULL) {
                if (j != i)
                    P[j] = P[i];
                if (P[j].k == &P[i].kfix)
                    P[j].k = &P[j].kfix;
                j++;
            }
        n = j;
    }

    /* 2. 流表 */
    flow_stage(w, P, n);
    /* 3. 头部规则（可缓存） */
    static_stage(w, rt, agen, P, n);
    /* 4. 每包 ACL */
    wide_stage(w, rt, P, n);

    /* 5. 每包：动态规则、关键字、HOST/URL/SNI、组合规则、输出 */
    for (uint16_t i = 0; i < n; i++) {
        struct pctx *p = &P[i];
        struct df_flow *f = p->f;
        uint16_t poff, plen;

        df_match_payload(p->pm, inner, &poff, &plen);
        if (f) {
            for (unsigned u = 0; u < sh->nusers; u++) {
                uint32_t r = f->dyn[u];
                if (!df_ridx_valid(r))
                    continue;
                if (df_meta(sh, r)->inc != f->dyn_inc[u] || w->now > f->dyn_exp[u]) {
                    f->dyn[u] = 0;
                    continue;
                }
                cand(w, p, r, DF_TS_DYN);
            }
        }
        if (rt->kw && (rt->kw_users || rt->combo_users)) {
            int skip = f && sh->kw_max_pkts && f->pkts[0] + f->pkts[1] > sh->kw_max_pkts;
            /* 已有动态绑定的流不必再扫描（没有组合规则需要关键字原子时） */
            if (!skip && f && !(rt->combo_users & rt->kw_users)) {
                skip = 1;
                for (unsigned u = 0; u < sh->nusers && skip; u++)
                    if ((rt->kw_users & (1u << u)) && sh->u[u].enabled && !df_ridx_valid(f->dyn[u]))
                        skip = 0;
            }
            if (!skip)
                kw_scan(w, rt, p, inner, poff, plen);
        }
        if (f && rt->info) {
            if (f->info_state == DF_INFO_PENDING && plen > 0 && rt->info_users)
                info_inspect(w, rt, p, inner, poff, plen);
            for (unsigned u = 0; u < sh->nusers; u++) {
                uint32_t r = f->info_best[u];
                if (df_ridx_valid(r) && df_meta(sh, r)->inc == f->info_inc[u])
                    cand(w, p, r, DF_TS_INFO | DF_TS_CACHED);
            }
            for (unsigned a = 0; a < f->ninfo_atoms; a++)
                add_atom(p, f->info_atoms[a]);
        }
        if (p->natoms && rt->combo) {
            struct comboctx cc = {w, p};
            df_combo_eval(rt->combo, p->atoms, p->natoms, p->pm, inner, p->d, combo_hit, &cc);
        }
        output_stage(w, p, inner, poff, plen);
    }
    df_worker_flush(w);
}
