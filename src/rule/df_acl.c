/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * 带掩码规则的 rte_acl 编译与查找。
 *
 * 并行编译的线程安全依据（DPDK 23.11 源码 lib/acl/rte_acl.c、acl_bld.c、acl_gen.c、tb_mem.c，
 * lib/eal/common/malloc_heap.c）：
 *   - rte_acl_create / rte_acl_free 对全局 ACL tailq 的查找、插入、删除都在
 *     rte_mcfg_tailq_write_lock() 内完成。rte_acl_create 遇到同名上下文会直接返回已有的那个
 *     （不报错），所以上下文名必须全局唯一：这里用原子计数器生成（name_seq）。
 *   - rte_acl_add_rules / rte_acl_build 只读写传入的 ctx：编译用的临时内存来自 acl_build_context
 *     （栈上）里的 tb_mem 池，用 calloc 分配；内存不足时 siglongjmp 跳回同一线程 acl_bld() 里的
 *     sigsetjmp。运行时结构用 rte_zmalloc_socket 分配，rte_malloc 的堆由堆自旋锁
 *     （heap->lock）保护，DPDK 文档（thread_safety_dpdk_functions.rst）注明 malloc 多线程安全。
 *     acl_get_best_alg() 只读 CPU 特性和 EAL 的 SIMD 位宽配置。没有其他全局可写状态。
 *   - 结论：不同线程同时创建、编译、释放各自的上下文是安全的；同一个上下文只由一个线程编译。
 *   - 编译线程用 rte_thread_create_control 创建，亲和性是 EAL 初始化前的 CPU 集合去掉所有 lcore，
 *     不占用 worker 的核；没有空闲 CPU 时（DPDK 让控制线程退回主 lcore）只用调用线程编译。
 *   - 编译线程只读块的成员列表和规则规格、写自己那个块的 ctx/rc/build_ns，不碰规则库的其他状态；
 *     调用线程等所有编译线程结束（rte_thread_join）后才读结果。
 */
#define _GNU_SOURCE   /* rte_cpuset_t（CPU_SETSIZE） */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <rte_acl.h>
#include <rte_errno.h>
#include <rte_lcore.h>
#include <rte_thread.h>

#include "rule/df_acl.h"

#define MAXF 20

struct fdef {
    uint8_t type, size, idx;
    uint8_t off;
};

struct layout {
    uint8_t     nf;
    uint8_t     len;
    struct fdef f[MAXF];
};

static struct layout layouts[DF_ACL_NK];

static void add_f(struct layout *l, uint8_t type, uint8_t size, uint8_t idx, uint8_t off)
{
    struct fdef *f = &l->f[l->nf++];
    f->type = type;
    f->size = size;
    f->idx = idx;
    f->off = off;
}

static void add_wide(struct layout *l, uint8_t b, uint8_t i)
{
    add_f(l, RTE_ACL_FIELD_TYPE_RANGE, 2, i, b);              /* vlan */
    add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 2, i, b + 2);        /* ethertype */
    add_f(l, RTE_ACL_FIELD_TYPE_RANGE, 2, i + 1, b + 4);      /* 载荷长度 */
    add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 1, i + 1, b + 6);    /* TCP 标志 */
    add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 1, i + 1, b + 7);    /* 填充 */
    add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 4, i + 2, b + 8);    /* smac[0..3] */
    add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 4, i + 3, b + 12);   /* dmac[0..3] */
    add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 2, i + 4, b + 16);   /* smac[4..5] */
    add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 2, i + 4, b + 18);   /* dmac[4..5] */
    l->len = b + 20;
}

/* 只在控制线程调用（编译线程启动之前已经初始化） */
static void layouts_init(void)
{
    static int done;
    struct layout *l;

    if (done)
        return;
    for (int k = 0; k < DF_ACL_NK; k++) {
        l = &layouts[k];
        memset(l, 0, sizeof(*l));
        add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 1, 0, 0);       /* proto */
        if (k == DF_ACL_N6 || k == DF_ACL_W6) {
            for (int i = 0; i < 4; i++)
                add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 4, (uint8_t)(1 + i), (uint8_t)(4 + 4 * i));
            for (int i = 0; i < 4; i++)
                add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 4, (uint8_t)(5 + i), (uint8_t)(20 + 4 * i));
            add_f(l, RTE_ACL_FIELD_TYPE_RANGE, 2, 9, 36);
            add_f(l, RTE_ACL_FIELD_TYPE_RANGE, 2, 9, 38);
            l->len = 40;
            if (k == DF_ACL_W6)
                add_wide(l, 40, 10);
        } else {
            add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 4, 1, 4);
            add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 4, 2, 8);
            add_f(l, RTE_ACL_FIELD_TYPE_RANGE, 2, 3, 12);
            add_f(l, RTE_ACL_FIELD_TYPE_RANGE, 2, 3, 14);
            l->len = 16;
            if (k != DF_ACL_N4)
                add_wide(l, 16, 4);
        }
    }
    done = 1;
}

uint32_t df_acl_input_len(unsigned kind)
{
    layouts_init();
    return kind < DF_ACL_NK ? layouts[kind].len : 0;
}

static int tuple_any(const struct df_mask_spec *s)
{
    return s->family == 0 && s->proto_mask == 0 && s->sport_lo == 0 && s->sport_hi == 0xffff &&
           s->dport_lo == 0 && s->dport_hi == 0xffff;
}

unsigned df_acl_kinds_of(const struct df_mask_spec *s)
{
    unsigned k;

    if (s->wide)
        k = s->family == DF_AF_V4 ? 1u << DF_ACL_W4
          : s->family == DF_AF_V6 ? 1u << DF_ACL_W6
          : (1u << DF_ACL_W4) | (1u << DF_ACL_W6);
    else
        k = s->family == DF_AF_V4 ? 1u << DF_ACL_N4
          : s->family == DF_AF_V6 ? 1u << DF_ACL_N6
          : (1u << DF_ACL_N4) | (1u << DF_ACL_N6);
    if (tuple_any(s))
        k |= 1u << DF_ACL_L2;
    return k;
}

static void set_bm(struct rte_acl_field *f, uint8_t size, const uint8_t *v, const uint8_t *m)
{
    switch (size) {
    case 1: f->value.u8 = v[0] & m[0]; f->mask_range.u8 = m[0]; break;
    case 2: f->value.u16 = df_rd16(v) & df_rd16(m); f->mask_range.u16 = df_rd16(m); break;
    default: f->value.u32 = df_rd32(v) & df_rd32(m); f->mask_range.u32 = df_rd32(m); break;
    }
}

static void set_range(struct rte_acl_field *f, uint16_t lo, uint16_t hi)
{
    f->value.u16 = lo;
    f->mask_range.u16 = hi;
}

/* 填一条 ACL 规则；swap 为 1 时交换源/目的（双向规则的反向） */
static void fill_rule(unsigned kind, struct rte_acl_rule *r, const struct df_acl_in *in, int swap)
{
    const struct df_mask_spec *s = in->s;
    const struct layout *l = &layouts[kind];
    const uint8_t *sip = swap ? s->dip : s->sip, *sipm = swap ? s->dip_mask : s->sip_mask;
    const uint8_t *dip = swap ? s->sip : s->dip, *dipm = swap ? s->sip_mask : s->dip_mask;
    uint16_t splo = swap ? s->dport_lo : s->sport_lo, sphi = swap ? s->dport_hi : s->sport_hi;
    uint16_t dplo = swap ? s->sport_lo : s->dport_lo, dphi = swap ? s->sport_hi : s->dport_hi;
    static const uint8_t zero[16];
    unsigned f = 0;
    int v6 = kind == DF_ACL_N6 || kind == DF_ACL_W6;
    uint32_t prio = in->prio > DF_PRIO_MAX ? DF_PRIO_MAX : in->prio;
    uint8_t b[2], bm[2];

    r->data.category_mask = 1;
    r->data.priority = (int32_t)(RTE_ACL_MAX_PRIORITY - prio);
    r->data.userdata = in->ridx;

    set_bm(&r->field[f++], 1, &s->proto, &s->proto_mask);
    if (s->family == 0) {           /* 不限地址 */
        sip = sipm = dip = dipm = zero;
    }
    for (int i = 0; i < (v6 ? 4 : 1); i++)
        set_bm(&r->field[f++], 4, sip + 4 * i, sipm + 4 * i);
    for (int i = 0; i < (v6 ? 4 : 1); i++)
        set_bm(&r->field[f++], 4, dip + 4 * i, dipm + 4 * i);
    set_range(&r->field[f++], splo, sphi);
    set_range(&r->field[f++], dplo, dphi);
    if (f == l->nf)
        return;
    set_range(&r->field[f++], s->vlan_lo, s->vlan_hi);
    df_wr16(b, s->etype);
    df_wr16(bm, s->etype_mask);
    set_bm(&r->field[f++], 2, b, bm);
    set_range(&r->field[f++], s->plen_lo, s->plen_hi);
    set_bm(&r->field[f++], 1, &s->tcpf, &s->tcpf_mask);
    set_bm(&r->field[f++], 1, zero, zero);
    set_bm(&r->field[f++], 4, s->smac, s->smac_mask);
    set_bm(&r->field[f++], 4, s->dmac, s->dmac_mask);
    set_bm(&r->field[f++], 2, s->smac + 4, s->smac_mask + 4);
    set_bm(&r->field[f++], 2, s->dmac + 4, s->dmac_mask + 4);
}

/* ---------------- 统计与调优 ---------------- */

static uint32_t g_live_ctx, g_live_chunks;   /* 原子更新 */
static uint32_t g_name_seq;                  /* 上下文名序号（原子），保证名字全局唯一 */
static unsigned g_threads;                   /* 0 = 自动 */
static uint64_t g_split_ns = (uint64_t)DF_ACL_SPLIT_MS * 1000000u;
static struct df_acl_stats g_last;
static uint64_t g_runs;

#define MAX_THREADS     16
#define AUTO_THREADS    8       /* 自动时的上限：dfbench 1000 条批量调整 4 线程 1.1 s、8 线程 0.72 s */
#define MIN_SPLIT_RULES 64      /* 少于 2 倍这个数的块不再按时间拆分 */
#define MAX_ROUNDS      24

void df_acl_tune(unsigned threads, uint64_t split_ns)
{
    g_threads = threads > MAX_THREADS ? MAX_THREADS : threads;
    g_split_ns = split_ns ? split_ns : (uint64_t)DF_ACL_SPLIT_MS * 1000000u;
}

void df_acl_get_stats(struct df_acl_stats *st)
{
    *st = g_last;
    st->runs = g_runs;
    st->live_ctx = __atomic_load_n(&g_live_ctx, __ATOMIC_RELAXED);
    st->live_chunks = __atomic_load_n(&g_live_chunks, __ATOMIC_RELAXED);
}

/* ---------------- 编译一个上下文 ---------------- */

/* 编译一个上下文；返回 0 成功，-E2BIG 表示规则太复杂需要拆分，其他为错误。可在编译线程调用 */
static int build_one(unsigned kind, const char *name, const struct df_acl_in *rules, uint32_t n,
                     size_t max_size, int socket, struct rte_acl_ctx **out, struct df_err *e)
{
    const struct layout *l = &layouts[kind];
    struct rte_acl_param ap;
    struct rte_acl_config cfg;
    struct rte_acl_ctx *ctx;
    uint32_t nr = 0, rsz;
    uint8_t *buf;
    int rc;

    for (uint32_t i = 0; i < n; i++)
        nr += rules[i].s->bidir ? 2 : 1;
    rsz = RTE_ACL_RULE_SZ(l->nf);
    buf = calloc(nr, rsz);
    if (buf == NULL) {
        DF_ERRF(e, "out of memory");
        return -ENOMEM;
    }
    nr = 0;
    for (uint32_t i = 0; i < n; i++) {
        fill_rule(kind, (struct rte_acl_rule *)(buf + (size_t)nr++ * rsz), &rules[i], 0);
        if (rules[i].s->bidir)
            fill_rule(kind, (struct rte_acl_rule *)(buf + (size_t)nr++ * rsz), &rules[i], 1);
    }

    memset(&ap, 0, sizeof(ap));
    ap.name = name;
    ap.socket_id = socket;
    ap.rule_size = rsz;
    ap.max_rule_num = nr;
    ctx = rte_acl_create(&ap);
    if (ctx == NULL) {
        DF_ERRF(e, "rte_acl_create(%s) failed: %s", name, rte_strerror(rte_errno));
        free(buf);
        return -ENOMEM;
    }
    __atomic_fetch_add(&g_live_ctx, 1, __ATOMIC_RELAXED);
    rc = rte_acl_add_rules(ctx, (const struct rte_acl_rule *)buf, nr);
    free(buf);
    if (rc != 0) {
        DF_ERRF(e, "rte_acl_add_rules(%s) failed: %d", name, rc);
        rte_acl_free(ctx);
        __atomic_fetch_sub(&g_live_ctx, 1, __ATOMIC_RELAXED);
        return rc;
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.num_categories = 1;
    cfg.num_fields = l->nf;
    for (unsigned i = 0; i < l->nf; i++) {
        cfg.defs[i].type = l->f[i].type;
        cfg.defs[i].size = l->f[i].size;
        cfg.defs[i].field_index = (uint8_t)i;
        cfg.defs[i].input_index = l->f[i].idx;
        cfg.defs[i].offset = l->f[i].off;
    }
    cfg.max_size = max_size;
    rc = rte_acl_build(ctx, &cfg);
    if (rc != 0) {
        rte_acl_free(ctx);
        __atomic_fetch_sub(&g_live_ctx, 1, __ATOMIC_RELAXED);
        if (n > 1)
            return -E2BIG;
        DF_ERRF(e, "ACL build failed: %s", rte_strerror(-rc));
        return rc;
    }
    *out = ctx;
    return 0;
}

/* ---------------- 块 ---------------- */

struct df_acl_chunk {
    uint32_t            ref;        /* 引用它的已发布/待发布 set 数（只在控制线程修改） */
    uint32_t            n;          /* 成员数 */
    uint64_t            build_ns;   /* 上次编译的线程 CPU 时间 */
    struct rte_acl_ctx *ctx;        /* 编译线程写 */
    int32_t             rc;         /* 编译线程写：上次编译结果 */
    uint8_t             built;      /* 本轮编译过 */
    uint8_t             split;      /* 本轮要拆分 */
    uint8_t             pad[2];
    struct df_acl_in    in[];       /* 成员，按野度排序；prio 为编译时的优先级 */
};

static struct df_acl_chunk *chunk_new(const struct df_acl_in *in, uint32_t n)
{
    struct df_acl_chunk *c = malloc(sizeof(*c) + sizeof(c->in[0]) * (n ? n : 1));

    if (c == NULL)
        return NULL;
    memset(c, 0, sizeof(*c));
    c->n = n;
    if (n)
        memcpy(c->in, in, sizeof(c->in[0]) * n);
    __atomic_fetch_add(&g_live_chunks, 1, __ATOMIC_RELAXED);
    return c;
}

static void chunk_destroy(struct df_acl_chunk *c)
{
    if (c == NULL)
        return;
    if (c->ctx) {
        rte_acl_free(c->ctx);
        __atomic_fetch_sub(&g_live_ctx, 1, __ATOMIC_RELAXED);
    }
    __atomic_fetch_sub(&g_live_chunks, 1, __ATOMIC_RELAXED);
    free(c);
}

static void chunk_put(struct df_acl_chunk *c)
{
    if (c != NULL && --c->ref == 0)
        chunk_destroy(c);
}

void df_acl_free(struct df_acl_set *set)
{
    if (set == NULL)
        return;
    for (uint32_t i = 0; i < set->n; i++)
        chunk_put(set->chunk[i]);
    free(set);
}

int df_acl_chunk_of(const struct df_acl_set *set, uint32_t ridx)
{
    for (uint32_t i = 0; set && i < set->n; i++)
        for (uint32_t j = 0; j < set->chunk[i]->n; j++)
            if (set->chunk[i]->in[j].ridx == ridx)
                return (int)i;
    return -1;
}

void df_acl_chunk_info(const struct df_acl_set *set, uint32_t i, uint32_t *nrules, uint64_t *build_ns)
{
    *nrules = i < set->n ? set->chunk[i]->n : 0;
    *build_ns = i < set->n ? set->chunk[i]->build_ns : 0;
}

/* ---------------- 野度排序 ---------------- */

/*
 * rte_acl 按字段野度（掩码里 0 位的比例、范围宽度占比，0..100）从野到细排序后逐条并入 trie。
 * 切块前按同样的键排序（第 0 个字段协议不参与比较，与 rte_acl 一致），野度相近的规则进同一块：
 * 把很野的规则和大量细规则放进同一个上下文会让 trie 节点数暴增、编译很慢。
 * 双向规则取两个方向里更野的那个。
 */
struct skey {
    uint8_t  k[MAXF];
    uint32_t i;
};

static void wild_key(unsigned kind, const struct rte_acl_rule *r, uint8_t *k)
{
    const struct layout *l = &layouts[kind];

    for (unsigned f = 1; f < l->nf; f++) {
        const struct rte_acl_field *fd = &r->field[f];
        unsigned bits = 8u * l->f[f].size, w;

        if (l->f[f].type == RTE_ACL_FIELD_TYPE_RANGE) {
            unsigned lo = fd->value.u16, hi = fd->mask_range.u16;
            w = hi >= lo ? (hi - lo) * 100u / 0xffffu : 0;
        } else {
            uint32_t m = bits == 8 ? fd->mask_range.u8 : bits == 16 ? fd->mask_range.u16 : fd->mask_range.u32;
            w = (bits - (unsigned)__builtin_popcount(m)) * 100u / bits;
        }
        k[f - 1] = (uint8_t)w;
    }
}

static int cmp_skey(const void *a, const void *b)
{
    const struct skey *x = a, *y = b;
    int c = memcmp(y->k, x->k, sizeof(x->k));    /* 野的在前 */

    if (c)
        return c;
    return x->i < y->i ? -1 : x->i > y->i;
}

static void rule_key(unsigned kind, const struct df_acl_in *in, uint8_t *k)
{
    uint8_t rb[RTE_ACL_RULE_SZ(MAXF)] __attribute__((aligned(8)));
    struct rte_acl_rule *r = (struct rte_acl_rule *)rb;

    memset(k, 0, MAXF);
    fill_rule(kind, r, in, 0);
    wild_key(kind, r, k);
    if (in->s->bidir) {
        uint8_t k2[MAXF] = {0};
        fill_rule(kind, r, in, 1);
        wild_key(kind, r, k2);
        if (memcmp(k2, k, MAXF) > 0)
            memcpy(k, k2, MAXF);
    }
}

/* 排序后的规则写入 out[n]；keys 非空时同时输出排序后的键 */
static int sort_rules(unsigned kind, const struct df_acl_in *rules, uint32_t n, struct df_acl_in *out,
                      uint8_t (*keys)[MAXF])
{
    struct skey *sk = malloc(sizeof(*sk) * (n ? n : 1));

    if (sk == NULL)
        return -1;
    for (uint32_t i = 0; i < n; i++) {
        rule_key(kind, &rules[i], sk[i].k);
        sk[i].i = i;
    }
    qsort(sk, n, sizeof(*sk), cmp_skey);
    for (uint32_t i = 0; i < n; i++) {
        out[i] = rules[sk[i].i];
        if (keys)
            memcpy(keys[i], sk[i].k, MAXF);
    }
    free(sk);
    return 0;
}

/* ---------------- 一批编译 ---------------- */

struct pset {
    unsigned              kind;
    char                  name[24];
    uint32_t              n, cap;
    struct df_acl_chunk **chunk;
    uint8_t              *fresh;     /* 1 = 本批新建（编译结果归本批，take 之前由本批释放） */
    uint64_t              split_ns;  /* 单块编译时间上限，0 = 不按时间拆分 */
    uint32_t              base_avg;  /* 0 = 从头切块，take 时按结果计算 */
    uint8_t               taken;
};

#define MAX_PSETS (DF_ACL_NK * DF_MAX_USER)

struct df_acl_batch {
    size_t      max_size;
    int         socket;
    unsigned    nset;
    struct pset set[MAX_PSETS];
};

struct df_acl_batch *df_acl_batch_new(size_t max_size, int socket, struct df_err *e)
{
    struct df_acl_batch *b = calloc(1, sizeof(*b));

    layouts_init();
    if (b == NULL) {
        DF_ERRF(e, "out of memory");
        return NULL;
    }
    b->max_size = max_size;
    b->socket = socket;
    return b;
}

static struct pset *pset_new(struct df_acl_batch *b, unsigned kind, const char *name, struct df_err *e)
{
    struct pset *p;

    if (b->nset >= MAX_PSETS || kind >= DF_ACL_NK) {
        DF_ERRF(e, "too many ACL sets in one build");
        return NULL;
    }
    p = &b->set[b->nset++];
    memset(p, 0, sizeof(*p));
    p->kind = kind;
    snprintf(p->name, sizeof(p->name), "%s", name ? name : "acl");
    return p;
}

static int pset_add(struct pset *p, struct df_acl_chunk *c, uint8_t fresh)
{
    if (p->n == p->cap) {
        uint32_t cap = p->cap ? p->cap * 2 : 16;
        struct df_acl_chunk **nc = realloc(p->chunk, sizeof(*nc) * cap);
        uint8_t *nf;
        if (nc == NULL)
            return -1;
        p->chunk = nc;
        nf = realloc(p->fresh, cap);
        if (nf == NULL)
            return -1;
        p->fresh = nf;
        p->cap = cap;
    }
    p->chunk[p->n] = c;
    p->fresh[p->n] = fresh;
    p->n++;
    return 0;
}

static uint64_t split_budget(unsigned kind)
{
    if (g_split_ns == UINT64_MAX)
        return 0;
    /*
     * W4/W6/L2 每包查找：多一个上下文每个报文就多一次查找（dfbench 满配的 W4 拆成 2 块时每包查找
     * 慢约 12%），放宽到 2 倍，满配的 W4（约 1800 条，编译 0.3～0.44 s）不拆。
     */
    return kind == DF_ACL_N4 || kind == DF_ACL_N6 ? g_split_ns : g_split_ns * 2;
}

/* 已排序的 n 条规则切成每块最多 chunk 条（0 = 不限）、大小相近的新块，追加到 p */
static int pset_slice(struct pset *p, const struct df_acl_in *sorted, uint32_t n, uint32_t chunk)
{
    uint32_t nch = chunk ? (n + chunk - 1) / chunk : 1, per, off = 0;

    if (n == 0)
        return 0;
    per = (n + nch - 1) / nch;
    for (uint32_t k = 0; k < nch && off < n; k++) {
        uint32_t m = n - off < per ? n - off : per;
        struct df_acl_chunk *c = chunk_new(sorted + off, m);
        if (c == NULL || pset_add(p, c, 1) < 0) {
            chunk_destroy(c);
            return -1;
        }
        off += m;
    }
    return 0;
}

int df_acl_batch_build(struct df_acl_batch *b, unsigned kind, const char *name,
                       const struct df_acl_in *rules, uint32_t n, uint32_t chunk, struct df_err *e)
{
    struct pset *p = pset_new(b, kind, name, e);
    struct df_acl_in *sorted;

    if (p == NULL)
        return -1;
    p->split_ns = split_budget(kind);
    if (n == 0)
        return (int)(p - b->set);
    sorted = malloc(sizeof(*sorted) * n);
    if (sorted == NULL || sort_rules(kind, rules, n, sorted, NULL) < 0 || pset_slice(p, sorted, n, chunk) < 0) {
        free(sorted);
        DF_ERRF(e, "out of memory");
        return -1;
    }
    free(sorted);
    return (int)(p - b->set);
}

/* 块成员的当前状态（按 meta 的优先级） */
static int member_stale(const struct df_acl_in *m, const struct df_rule_meta *meta)
{
    return meta[df_ridx_local(m->ridx)].prio != m->prio;
}

int df_acl_batch_update(struct df_acl_batch *b, unsigned kind, const struct df_acl_set *old, const char *name,
                        df_acl_keep_fn keep, void *kctx, const struct df_acl_in *add, uint32_t nadd,
                        const struct df_rule_meta *meta, uint32_t chunk, uint32_t *nchanged, struct df_err *e)
{
    struct pset *p;
    struct df_acl_in *sadd = NULL, *tmp = NULL;
    uint8_t (*akey)[MAXF] = NULL;
    uint32_t *from = NULL, kept = 0, touched = 0, cap = 0, hint;
    uint8_t *state = NULL;          /* 每块：0 共享，1 只有优先级过期，2 成员有增删 */
    int idx = -1;

    *nchanged = 0;
    if (old == NULL || old->n == 0) {
        idx = df_acl_batch_build(b, kind, name, add, nadd, chunk, e);
        *nchanged = idx >= 0 ? b->set[idx].n : 0;
        return idx;
    }
    p = pset_new(b, kind, name, e);
    if (p == NULL)
        return -1;
    p->split_ns = split_budget(kind);
    sadd = malloc(sizeof(*sadd) * (nadd ? nadd : 1));
    akey = malloc(sizeof(*akey) * (nadd ? nadd : 1));
    from = calloc(old->n + 1, sizeof(*from));
    state = calloc(old->n, 1);
    if (!sadd || !akey || !from || !state || sort_rules(kind, add, nadd, sadd, akey) < 0)
        goto oom;

    /*
     * 新规则按野度键插进键范围对应的块：块按键从大到小排列，规则进第一个"末成员的键不大于它"的块，
     * 比所有块都小的进最后一块。新规则已排好序，块下标单调递增。from[i]..from[i+1] 为第 i 块分到的新规则。
     */
    {
        uint32_t a = 0;
        for (uint32_t i = 0; i < old->n; i++) {
            const struct df_acl_chunk *c = old->chunk[i];
            uint8_t last[MAXF];
            from[i] = a;
            rule_key(kind, &c->in[c->n - 1], last);
            while (a < nadd && (i == old->n - 1 || memcmp(akey[a], last, MAXF) >= 0))
                a++;
        }
        from[old->n] = nadd;
    }
    for (uint32_t i = 0; i < old->n; i++) {
        const struct df_acl_chunk *c = old->chunk[i];
        uint32_t nk = 0, st = 0;
        for (uint32_t j = 0; j < c->n; j++) {
            if (keep(kctx, c->in[j].ridx, c->in[j].s)) {
                nk++;
                st |= member_stale(&c->in[j], meta) ? 1 : 0;
            }
        }
        kept += nk;
        if (nk != c->n || from[i + 1] > from[i])
            st = 2;
        state[i] = (uint8_t)st;
        touched += st == 2;
        if (c->n + from[i + 1] - from[i] > cap)
            cap = c->n + from[i + 1] - from[i];
    }
    /*
     * 整类重新切块：
     *   - 平均每块规则数比上次从头切块时少 20% 以上（按时间拆分、删除让块越来越碎，每个上下文每个
     *     新流都要查一次）：从头切块，块的初始大小用配置值；
     *   - 半数以上的块要重编译（代价与整类重建相当，顺便重新均衡）：初始大小沿用原来的平均值，
     *     原来按编译时间拆分过的不必再拆一遍。
     */
    hint = old->n > 1 ? (old->nrules + old->n - 1) / old->n : chunk;
    if (chunk && hint > chunk)
        hint = chunk;
    if (old->base_avg && old->n > 2 && (uint64_t)(kept + nadd) * 5 < (uint64_t)old->base_avg * old->n * 4) {
        hint = chunk;
        p->base_avg = 0;
    } else {
        p->base_avg = old->base_avg;
    }
    if (p->base_avg == 0 || touched * 2 > old->n) {
        uint32_t n = 0;
        tmp = malloc(sizeof(*tmp) * (kept + nadd + 1));
        if (tmp == NULL)
            goto oom;
        for (uint32_t i = 0; i < old->n; i++)
            for (uint32_t j = 0; j < old->chunk[i]->n; j++) {
                const struct df_acl_in *m = &old->chunk[i]->in[j];
                if (keep(kctx, m->ridx, m->s)) {
                    tmp[n] = *m;
                    tmp[n++].prio = meta[df_ridx_local(m->ridx)].prio;
                }
            }
        memcpy(tmp + n, add, sizeof(*add) * nadd);
        n += nadd;
        free(sadd);
        sadd = malloc(sizeof(*sadd) * (n ? n : 1));
        if (sadd == NULL || sort_rules(kind, tmp, n, sadd, NULL) < 0 || pset_slice(p, sadd, n, hint) < 0)
            goto oom;
        *nchanged = p->n ? p->n : 1;
        idx = (int)(p - b->set);
        goto out;
    }
    tmp = malloc(sizeof(*tmp) * (cap ? cap : 1));
    if (tmp == NULL)
        goto oom;
    for (uint32_t i = 0; i < old->n; i++) {
        struct df_acl_chunk *c = old->chunk[i];
        uint32_t n = 0;

        if (state[i] == 0) {
            if (pset_add(p, c, 0) < 0)
                goto oom;
            continue;
        }
        (*nchanged)++;
        for (uint32_t j = 0; j < c->n; j++)
            if (keep(kctx, c->in[j].ridx, c->in[j].s)) {
                tmp[n] = c->in[j];
                tmp[n++].prio = meta[df_ridx_local(c->in[j].ridx)].prio;
            }
        if (state[i] == 1) {
            /* 只有优先级过期：成员不变，保留原来的顺序和上次的编译时间 */
            struct df_acl_chunk *nc = chunk_new(tmp, n);
            if (nc == NULL)
                goto oom;
            nc->build_ns = c->build_ns;
            if (pset_add(p, nc, 1) < 0) {
                chunk_destroy(nc);
                goto oom;
            }
            continue;
        }
        memcpy(tmp + n, sadd + from[i], sizeof(*tmp) * (from[i + 1] - from[i]));
        n += from[i + 1] - from[i];
        if (n == 0)
            continue;                         /* 成员全删了：去掉这个块 */
        {
            struct df_acl_in *srt = malloc(sizeof(*srt) * n);
            int r = srt ? sort_rules(kind, tmp, n, srt, NULL) : -1;
            if (r == 0)
                r = pset_slice(p, srt, n, chunk);
            free(srt);
            if (r < 0)
                goto oom;
        }
    }
    idx = (int)(p - b->set);
    goto out;
oom:
    DF_ERRF(e, "out of memory");
    idx = -1;
out:
    free(sadd);
    free(akey);
    free(from);
    free(state);
    free(tmp);
    return idx;
}

uint32_t df_acl_batch_nrules(const struct df_acl_batch *b, int i)
{
    uint32_t n = 0;

    if (i < 0 || (unsigned)i >= b->nset)
        return 0;
    for (uint32_t k = 0; k < b->set[i].n; k++)
        n += b->set[i].chunk[k]->n;
    return n;
}

void df_acl_batch_drop(struct df_acl_batch *b, int i)
{
    struct pset *p;

    if (i < 0 || (unsigned)i >= b->nset || b->set[i].taken)
        return;
    p = &b->set[i];
    for (uint32_t k = 0; k < p->n; k++)
        if (p->fresh[k])
            chunk_destroy(p->chunk[k]);
    p->n = 0;
    p->taken = 1;
}

int df_acl_batch_reprio(struct df_acl_batch *b, const struct df_acl_set *old, const char *name,
                        const struct df_rule_meta *meta, uint32_t *nstale, struct df_err *e)
{
    struct pset *p;

    *nstale = 0;
    if (old == NULL) {
        DF_ERRF(e, "no ACL set to update");
        return -1;
    }
    p = pset_new(b, old->kind, name, e);
    if (p == NULL)
        return -1;
    p->split_ns = 0;      /* 优先级调整要尽快生效：不按时间拆分，只在编译失败时拆分 */
    p->base_avg = old->base_avg;
    for (uint32_t i = 0; i < old->n; i++) {
        struct df_acl_chunk *c = old->chunk[i], *nc;
        uint32_t j;

        for (j = 0; j < c->n; j++)
            if (meta[df_ridx_local(c->in[j].ridx)].prio != c->in[j].prio)
                break;
        if (j == c->n) {
            if (pset_add(p, c, 0) < 0)
                goto oom;
            continue;
        }
        /* 成员优先级变了：用当前优先级重编译这个块 */
        nc = chunk_new(c->in, c->n);
        if (nc == NULL)
            goto oom;
        for (j = 0; j < nc->n; j++)
            nc->in[j].prio = meta[df_ridx_local(nc->in[j].ridx)].prio;
        nc->build_ns = c->build_ns;
        if (pset_add(p, nc, 1) < 0) {
            chunk_destroy(nc);
            goto oom;
        }
        (*nstale)++;
    }
    return (int)(p - b->set);
oom:
    DF_ERRF(e, "out of memory");
    return -1;
}

/* ---------------- 并行编译 ---------------- */

struct job {
    struct df_acl_chunk *c;
    unsigned             kind;
    size_t               max_size;
    int                  socket;
    char                 name[RTE_ACL_NAMESIZE];
    struct df_err        err;
};

struct runq {
    struct job **jobs;
    uint32_t     n;
    uint32_t     next;      /* 原子 */
};

static uint64_t ts_ns(clockid_t clk)
{
    struct timespec ts;
    clock_gettime(clk, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static void job_build(struct job *j)
{
    uint64_t t0 = ts_ns(CLOCK_THREAD_CPUTIME_ID);
    struct df_acl_chunk *c = j->c;

    c->ctx = NULL;
    c->rc = build_one(j->kind, j->name, c->in, c->n, j->max_size, j->socket, &c->ctx, &j->err);
    c->build_ns = ts_ns(CLOCK_THREAD_CPUTIME_ID) - t0;
    c->built = 1;
}

static void run_loop(struct runq *q)
{
    for (;;) {
        uint32_t i = __atomic_fetch_add(&q->next, 1, __ATOMIC_RELAXED);
        if (i >= q->n)
            return;
        job_build(q->jobs[i]);
    }
}

static uint32_t helper_main(void *arg)
{
    run_loop(arg);
    return 0;
}

static uint32_t probe_main(void *arg)
{
    if (rte_thread_get_affinity_by_id(rte_thread_self(), arg) != 0)
        CPU_ZERO((rte_cpuset_t *)arg);
    return 0;
}

/* 控制线程可用、而调用线程（主 lcore）不在上面的 CPU 数；第一次调用时探测一次 */
static unsigned spare_cpus(void)
{
    static int done;
    static unsigned spare;
    rte_cpuset_t cs, self;
    rte_thread_t t;

    if (done)
        return spare;
    done = 1;
    CPU_ZERO(&cs);
    if (rte_thread_create_control(&t, "df-acl-probe", probe_main, &cs) != 0)
        return 0;
    rte_thread_join(t, NULL);
    if (rte_thread_get_affinity_by_id(rte_thread_self(), &self) != 0)
        return 0;
    for (unsigned c = 0; c < CPU_SETSIZE; c++)
        if (CPU_ISSET(c, &cs) && !CPU_ISSET(c, &self))
            spare++;
    return spare;
}

static unsigned threads_for(uint32_t njobs)
{
    unsigned t = g_threads ? g_threads : AUTO_THREADS;

    if (g_threads == 0 && t > 1 + spare_cpus())
        t = 1 + spare_cpus();
    if (t > njobs)
        t = njobs;
    return t ? t : 1;
}

/* 并行编译 jobs；返回使用的线程数（含调用线程） */
static unsigned run_parallel(struct job **jobs, uint32_t n)
{
    struct runq q = {jobs, n, 0};
    rte_thread_t tid[MAX_THREADS];
    unsigned want = threads_for(n), nh = 0;

    for (unsigned i = 1; i < want; i++) {
        if (rte_thread_create_control(&tid[nh], "df-acl-bld", helper_main, &q) != 0)
            break;      /* 建不了线程就少用几个，调用线程照样能编译完 */
        nh++;
    }
    run_loop(&q);
    for (unsigned i = 0; i < nh; i++)
        rte_thread_join(tid[i], NULL);
    return nh + 1;
}

static int cmp_job(const void *a, const void *b)
{
    const struct job *x = *(const struct job *const *)a, *y = *(const struct job *const *)b;

    /* 预计耗时长的先编译（上次编译时间，没有就按规则数；再按登记顺序，野的块在前） */
    if (x->c->build_ns != y->c->build_ns)
        return x->c->build_ns > y->c->build_ns ? -1 : 1;
    if (x->c->n != y->c->n)
        return x->c->n > y->c->n ? -1 : 1;
    return x < y ? -1 : x > y;
}

/*
 * 拆分本轮标记的块：每个变成前后两半，待下一轮编译。先分配好全部新块再替换，
 * 内存不足时原数组不变（被标记的块没有上下文，由 df_acl_batch_free 释放）。
 */
static int pset_split(struct pset *p)
{
    uint32_t extra = 0, k = 0;
    struct df_acl_chunk **nc;
    uint8_t *nf;

    for (uint32_t i = 0; i < p->n; i++)
        extra += p->fresh[i] && p->chunk[i]->split;
    if (extra == 0)
        return 0;
    nc = calloc(p->n + extra, sizeof(*nc));
    nf = malloc(p->n + extra);
    if (nc == NULL || nf == NULL)
        goto fail;
    for (uint32_t i = 0; i < p->n; i++) {
        struct df_acl_chunk *c = p->chunk[i];
        uint32_t h = c->n / 2;

        if (!p->fresh[i] || !c->split) {
            nc[k] = c;
            nf[k++] = p->fresh[i];
            continue;
        }
        nf[k] = nf[k + 1] = 2;          /* 2 = 本次新分配 */
        nc[k] = chunk_new(c->in, h);
        nc[k + 1] = chunk_new(c->in + h, c->n - h);
        if (nc[k] == NULL || nc[k + 1] == NULL) {
            k += 2;
            goto fail;
        }
        nc[k]->build_ns = nc[k + 1]->build_ns = c->build_ns / 4;
        k += 2;
    }
    for (uint32_t i = 0; i < p->n; i++)
        if (p->fresh[i] && p->chunk[i]->split)
            chunk_destroy(p->chunk[i]);
    for (uint32_t i = 0; i < k; i++)
        nf[i] = nf[i] != 0;
    free(p->chunk);
    free(p->fresh);
    p->chunk = nc;
    p->fresh = nf;
    p->n = p->cap = k;
    return 0;
fail:
    for (uint32_t i = 0; nc && nf && i < k; i++)
        if (nf[i] == 2)
            chunk_destroy(nc[i]);
    free(nc);
    free(nf);
    return -1;
}

int df_acl_batch_run(struct df_acl_batch *b, struct df_err *e)
{
    uint64_t t0 = ts_ns(CLOCK_MONOTONIC);
    struct job *jobs = NULL, **jp = NULL;
    uint32_t cap = 0;
    int rc = 0;

    memset(&g_last, 0, sizeof(g_last));
    g_runs++;
    for (unsigned round = 0;; round++) {
        uint32_t nj = 0;

        for (unsigned s = 0; s < b->nset; s++)
            for (uint32_t i = 0; i < b->set[s].n; i++)
                nj += b->set[s].fresh[i] && b->set[s].chunk[i]->ctx == NULL;
        if (nj == 0)
            break;
        if (round >= MAX_ROUNDS) {
            DF_ERRF(e, "ACL build: too many split rounds");
            rc = -E2BIG;
            break;
        }
        if (nj > cap) {
            free(jobs);
            free(jp);
            jobs = calloc(nj, sizeof(*jobs));
            jp = calloc(nj, sizeof(*jp));
            cap = nj;
            if (jobs == NULL || jp == NULL) {
                DF_ERRF(e, "out of memory");
                rc = -ENOMEM;
                break;
            }
        }
        nj = 0;
        for (unsigned s = 0; s < b->nset; s++) {
            struct pset *p = &b->set[s];
            for (uint32_t i = 0; i < p->n; i++) {
                struct df_acl_chunk *c = p->chunk[i];
                struct job *j;
                if (!p->fresh[i])
                    continue;
                c->built = c->split = 0;
                if (c->ctx != NULL)
                    continue;
                j = &jobs[nj];
                memset(j, 0, sizeof(*j));
                j->c = c;
                j->kind = p->kind;
                j->max_size = b->max_size;
                j->socket = b->socket;
                snprintf(j->name, sizeof(j->name), "%.20s_%x", p->name,
                         __atomic_add_fetch(&g_name_seq, 1, __ATOMIC_RELAXED));
                jp[nj] = j;
                nj++;
            }
        }
        qsort(jp, nj, sizeof(*jp), cmp_job);
        {
            unsigned t = run_parallel(jp, nj);
            if (t > g_last.threads)
                g_last.threads = t;
        }
        g_last.jobs += nj;
        g_last.rounds = round + 1;
        /* 检查结果：失败（规则太复杂）或超时的块对半拆分 */
        for (uint32_t q = 0; q < nj && rc == 0; q++) {
            struct df_acl_chunk *c = jp[q]->c;
            g_last.cpu_ns_sum += c->build_ns;
            if (c->build_ns > g_last.cpu_ns_max)
                g_last.cpu_ns_max = c->build_ns;
            if (c->rc == -E2BIG && c->n > 1) {
                c->split = 1;
            } else if (c->rc != 0) {
                if (e)
                    *e = jp[q]->err;
                rc = c->rc < 0 ? c->rc : -EINVAL;
            }
        }
        if (rc != 0)
            break;
        for (unsigned s = 0; s < b->nset; s++) {
            struct pset *p = &b->set[s];
            for (uint32_t i = 0; i < p->n; i++) {
                struct df_acl_chunk *c = p->chunk[i];
                if (!p->fresh[i] || !c->built || c->ctx == NULL || p->split_ns == 0)
                    continue;
                if (c->build_ns > p->split_ns && c->n >= 2 * MIN_SPLIT_RULES) {
                    rte_acl_free(c->ctx);
                    __atomic_fetch_sub(&g_live_ctx, 1, __ATOMIC_RELAXED);
                    c->ctx = NULL;
                    c->split = 1;
                }
            }
            for (uint32_t i = 0; i < p->n; i++)
                g_last.splits += p->fresh[i] && p->chunk[i]->split;
            if (pset_split(p) < 0) {
                DF_ERRF(e, "out of memory");
                rc = -ENOMEM;
                break;
            }
        }
        if (rc != 0)
            break;
    }
    free(jobs);
    free(jp);
    g_last.wall_ns = ts_ns(CLOCK_MONOTONIC) - t0;
    return rc;
}

int df_acl_batch_take(struct df_acl_batch *b, int i, struct df_acl_set **out)
{
    struct pset *p;
    struct df_acl_set *set;

    *out = NULL;
    if (i < 0 || (unsigned)i >= b->nset || b->set[i].taken)
        return -1;
    p = &b->set[i];
    if (p->n == 0) {
        p->taken = 1;
        return 0;
    }
    set = malloc(sizeof(*set) + (sizeof(set->ctx[0]) + sizeof(set->chunk[0])) * p->n);
    if (set == NULL)
        return -1;
    set->n = p->n;
    set->nrules = 0;
    set->kind = p->kind;
    set->ctx = (struct rte_acl_ctx **)(set + 1);
    set->chunk = (struct df_acl_chunk **)(set->ctx + p->n);
    for (uint32_t k = 0; k < p->n; k++) {
        struct df_acl_chunk *c = p->chunk[k];
        set->chunk[k] = c;
        set->ctx[k] = c->ctx;
        set->nrules += c->n;
        c->ref++;
    }
    set->base_avg = p->base_avg ? p->base_avg : (set->nrules + set->n - 1) / set->n;
    p->taken = 1;
    *out = set;
    return 0;
}

void df_acl_batch_free(struct df_acl_batch *b)
{
    if (b == NULL)
        return;
    for (unsigned s = 0; s < b->nset; s++) {
        struct pset *p = &b->set[s];
        if (!p->taken)
            for (uint32_t i = 0; i < p->n; i++)
                if (p->fresh[i])
                    chunk_destroy(p->chunk[i]);
        free(p->chunk);
        free(p->fresh);
    }
    free(b);
}

struct df_acl_set *df_acl_build(unsigned kind, const char *name, const struct df_acl_in *rules,
                                uint32_t n, size_t max_size, int socket, struct df_err *e)
{
    struct df_acl_batch *b;
    struct df_acl_set *set = NULL;
    int i;

    if (kind >= DF_ACL_NK || n == 0)
        return NULL;
    b = df_acl_batch_new(max_size, socket, e);
    if (b == NULL)
        return NULL;
    i = df_acl_batch_build(b, kind, name, rules, n, 0, e);
    if (i >= 0 && df_acl_batch_run(b, e) == 0 && df_acl_batch_take(b, i, &set) < 0)
        DF_ERRF(e, "out of memory");
    df_acl_batch_free(b);
    return set;
}

/* ---------------- 查找 ---------------- */

void df_acl_fill(unsigned kind, const struct df_pkt_meta *m, int inner, const uint8_t *pkt,
                 uint8_t *buf)
{
    const struct df_key5 *k = df_match_key(m, inner);
    uint8_t b;

    memset(buf, 0, layouts[kind].len);
    buf[0] = k->proto;
    if (kind == DF_ACL_N6 || kind == DF_ACL_W6) {
        memcpy(buf + 4, k->sip, 16);
        memcpy(buf + 20, k->dip, 16);
        df_wr16(buf + 36, k->sport);
        df_wr16(buf + 38, k->dport);
        b = 40;
    } else {
        memcpy(buf + 4, k->sip, 4);
        memcpy(buf + 8, k->dip, 4);
        df_wr16(buf + 12, k->sport);
        df_wr16(buf + 14, k->dport);
        b = 16;
    }
    if (kind == DF_ACL_N4 || kind == DF_ACL_N6)
        return;
    {
        uint16_t off, len;

        df_wr16(buf + b, m->nvlan ? m->vlan_id[0] : 0);
        df_wr16(buf + b + 2, m->l2_proto);
        df_match_payload(m, inner, &off, &len);
        df_wr16(buf + b + 4, len);
        buf[b + 6] = df_match_tcpf(m, inner);
        if (m->nhdr && m->hdr[0].type == DF_HDR_ETH) {
            memcpy(buf + b + 8, pkt + 6, 4);
            memcpy(buf + b + 12, pkt, 4);
            memcpy(buf + b + 16, pkt + 10, 2);
            memcpy(buf + b + 18, pkt + 4, 2);
        }
    }
}

void df_acl_classify(const struct df_acl_set *set, const uint8_t **data, uint32_t *results,
                     uint32_t n, const struct df_rule_meta *meta)
{
    uint32_t tmp[64];

    rte_acl_classify(set->ctx[0], data, results, n, 1);
    for (uint32_t c = 1; c < set->n; c++) {
        for (uint32_t off = 0; off < n; off += 64) {
            uint32_t m = n - off < 64 ? n - off : 64;
            rte_acl_classify(set->ctx[c], data + off, tmp, m, 1);
            for (uint32_t i = 0; i < m; i++) {
                uint32_t r = tmp[i], *o = &results[off + i];
                if (r && (*o == 0 || meta[df_ridx_local(r)].prio < meta[df_ridx_local(*o)].prio))
                    *o = r;
            }
        }
    }
}
