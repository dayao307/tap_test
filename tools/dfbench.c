/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * dfbench：数据面压测工具，不需要网卡。
 *
 * 1. 按需求规格第 3.2 节的容量（乘 --scale）为每个用户生成各类规则，直接用 df_store_add 添加结构体
 *    并提交编译，记录每类规则的加载/编译耗时和进程内存（VmRSS/VmHWM）；
 * 2. 按 --flows 生成流：TCP/UDP、约 10% IPv6、约 10% VLAN、少量 VXLAN/GRE/MPLS 隧道，
 *    TCP 流首个数据包是 HTTP 请求或 TLS ClientHello，部分流的载荷带关键字；预先生成报文模板；
 * 3. 每个 lcore 一个 worker（run-to-completion，rte_eal_remote_launch），各自的 mempool：
 *    取 mbuf -> memcpy 模板并改写五元组（模拟网卡写入）-> 每批 32 个送进 df_worker_process，
 *    tx_fn 直接释放并计数；
 * 4. 先建流预热，再测稳态 --repeat 个窗口（每个 --seconds 秒）取中位数。每批分段计时，
 *    分别给出取 mbuf、memcpy、worker 处理（含 tick 和发送释放）的每包周期。
 *
 * 可选：--stages 规则逐类叠加测增量开销；--scaling 用 1..N 个 lcore 测扩展比；
 *       --micro 热缓存下各引擎函数的微基准；
 *       --acl-chunk 设置带掩码规则 ACL 的分块大小，--prio-test 测优先级调整生效耗时。
 */
#define _GNU_SOURCE
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <math.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <rte_cycles.h>
#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_memcpy.h>
#include <rte_mempool.h>
#include <rte_pause.h>
#include <rte_rcu_qsbr.h>

#include "common/df_json.h"
#include "ctrl/df_store.h"
#include "dp/df_worker.h"
#include "flow/df_flow.h"
#include "rule/df_acl.h"
#include "rule/df_exact.h"
#include "rule/df_info.h"
#include "rule/df_kw.h"

#include "../tests/pktbuild.h"
#include "../tests/tlsbuild.h"

#define BURST        32
#define MAX_LC       64
#define MAX_WIN      16
#define TMPL_MAX     1536
#define NVAR         16          /* 每种形状/长度的模板变体数 */
#define KWT_N        4096        /* 带关键字的模板对数 */
#define POOL_MBUFS   16383
#define FLOW_IDX_BITS 24

/* ---------------- 规则类别 ---------------- */

enum { C_EX4, C_EX6, C_MASK, C_KW, C_HOST, C_URL, C_SNI, C_COMBO, C_N };
static const char *const CLS_NAME[C_N] = {"exact4", "exact6", "mask", "keyword", "host", "url", "sni", "combo"};
static const uint32_t CLS_FULL[C_N] = {2000000, 1000000, 100000, 10000, 100000, 100000, 100000, 5000};
static const uint8_t CLS_TYPE[C_N] = {DF_RT_EXACT, DF_RT_EXACT, DF_RT_MASK, DF_RT_KW, DF_RT_HOST,
                                      DF_RT_URL, DF_RT_SNI, DF_RT_COMBO};
static const char *const RT_NAME[DF_RT_NTYPES] = {"none", "exact", "mask", "keyword", "host",
                                                  "url", "sni", "combo", "atom"};

/* 流量命中类别（--hit-ratio） */
enum { H_EXACT, H_MASK, H_KW, H_HOST, H_URL, H_SNI, H_COMBO, H_N };
static const char *const HIT_NAME[H_N] = {"exact", "mask", "kw", "host", "url", "sni", "combo"};
static const double HIT_DEF[H_N] = {0.10, 0.10, 0.05, 0.04, 0.03, 0.06, 0.02};

/* 封装 */
enum { E_PLAIN, E_VLAN, E_VXLAN, E_GRE, E_MPLS, E_N };
/* 报文长度类别：线上帧长（含 FCS），mbuf 长度 = 帧长 - 4 */
enum { K_SMALL, K_MID, K_BIG, K_N };
static const unsigned K_WIRE[K_N] = {64, 576, 1500};

enum { APP_NONE, APP_HTTP, APP_TLS };

/* ---------------- 配置 ---------------- */

struct gcfg {
    unsigned users;
    double   scale;
    uint32_t flows;
    int      per_worker;
    unsigned pkt_size;
    double   seconds;
    unsigned repeat;
    unsigned lc[MAX_LC];
    unsigned nlc;
    int      main_lc;
    int      scaling, stages, micro, json;
    int      kw_mixed;             /* --kw-bases mixed：5% 各以 L2/L3/L4 为基准，其余以载荷为基准 */
    unsigned skip;                 /* --skip-rules：不加载的规则类别位图 */
    int      engine;
    double   hit[H_N];
    unsigned mem_mb, max_rss_mb;
    uint64_t seed;
    uint32_t n[C_N];               /* 每用户每类规则数 */
    uint32_t idbase[C_N];
    uint32_t acl_chunk;            /* --acl-chunk：N4/N6 每块规则数，0 = 自动 */
    unsigned acl_threads;          /* --acl-threads：编译线程数上限，0 = 自动 */
    uint64_t acl_split_ns;         /* --acl-split-ms：单块编译时间上限，0 = 默认，UINT64_MAX = 不拆分 */
    uint32_t prio_test, prio_batch;   /* --prio-test N：逐条调整 N 次；--prio-batch B：再批量调整 B 条 */
    double   kw_w[K_N];            /* 长度类别权重 */
    uint64_t hz;
};
static struct gcfg G;

/* 结构化输出（--json）放 stdout，其余文字输出放 OUT */
static FILE *OUT;

/* ---------------- 工具 ---------------- */

static inline uint64_t mix64(uint64_t x)
{
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ull;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebull;
    x ^= x >> 31;
    return x;
}

struct rng {
    uint64_t s;
};

static inline uint64_t rnd(struct rng *r)
{
    /* splitmix64：质量够用且快 */
    uint64_t z = (r->s += 0x9E3779B97F4A7C15ull);
    return mix64(z);
}

static inline uint32_t rndn(struct rng *r, uint32_t n)
{
    return n ? (uint32_t)(((rnd(r) >> 32) * (uint64_t)n) >> 32) : 0;
}

static struct rng rng_of(unsigned cls, unsigned u, uint64_t i, unsigned k)
{
    struct rng r = {mix64(G.seed ^ ((uint64_t)cls << 58) ^ ((uint64_t)u << 54) ^ ((uint64_t)k << 48) ^ i)};
    return r;
}

static uint64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000 + (uint64_t)ts.tv_nsec / 1000;
}

static void mem_read(uint64_t *rss_kb, uint64_t *hwm_kb)
{
    char line[256];
    FILE *f = fopen("/proc/self/status", "r");

    *rss_kb = *hwm_kb = 0;
    if (f == NULL)
        return;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmRSS:", 6) == 0)
            *rss_kb = strtoull(line + 6, NULL, 10);
        else if (strncmp(line, "VmHWM:", 6) == 0)
            *hwm_kb = strtoull(line + 6, NULL, 10);
    }
    fclose(f);
}

static double heap_mb(void)
{
    struct rte_malloc_socket_stats st;

    if (rte_malloc_get_socket_stats(0, &st) != 0)
        return 0;
    return (double)st.heap_allocsz_bytes / 1048576.0;
}

static char RTDIR[128];

static void loadavg(char *out, size_t cap)
{
    FILE *f = fopen("/proc/loadavg", "r");

    out[0] = '\0';
    if (f) {
        if (fgets(out, (int)cap, f) == NULL)
            out[0] = '\0';
        fclose(f);
    }
    out[strcspn(out, "\n")] = '\0';
}

static char LOAD0[64], LOAD1[64];

static void cleanup_exit(int code)
{
    rte_eal_cleanup();
    if (RTDIR[0])
        rmdir(RTDIR);
    exit(code);
}

static void check_rss(const char *where)
{
    uint64_t rss, hwm;

    mem_read(&rss, &hwm);
    if (G.max_rss_mb && hwm / 1024 > G.max_rss_mb) {
        fprintf(stderr, "dfbench: peak RSS %" PRIu64 " MB exceeds --max-rss %u MB (%s); "
                "use a smaller --scale/--flows\n", hwm / 1024, G.max_rss_mb, where);
        cleanup_exit(1);
    }
}

static int cmp_dbl(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}

static double median(const double *v, unsigned n)
{
    double t[MAX_WIN];

    if (n == 0)
        return 0;
    memcpy(t, v, sizeof(double) * n);
    qsort(t, n, sizeof(double), cmp_dbl);
    return n % 2 ? t[n / 2] : (t[n / 2 - 1] + t[n / 2]) / 2;
}

static double vmin(const double *v, unsigned n)
{
    double m = n ? v[0] : 0;
    for (unsigned i = 1; i < n; i++)
        m = v[i] < m ? v[i] : m;
    return m;
}

static double vmax(const double *v, unsigned n)
{
    double m = n ? v[0] : 0;
    for (unsigned i = 1; i < n; i++)
        m = v[i] > m ? v[i] : m;
    return m;
}

/* ---------------- 地址空间 ----------------
 * 精确规则：10/8 -> 11/8（IPv6 2001:db8:a:: -> 2001:db8:b::）
 * 掩码规则：20/8 -> 21/8（IPv6 2001:db8:20:: -> 2001:db8:21::）
 * 其余流量：100.64/10 -> 198.18/15（IPv6 2001:db8:100:: -> 2001:db8:198::），不会命中五元组规则
 */
static void v4_in(uint8_t *a, uint32_t base, uint32_t hostbits, uint64_t r)
{
    df_wr32(a, base | ((uint32_t)r & ((1u << hostbits) - 1)));
}

static void v6_in(uint8_t *a, uint16_t sub, struct rng *r)
{
    uint64_t x = rnd(r), y = rnd(r);

    memset(a, 0, 16);
    a[0] = 0x20; a[1] = 0x01; a[2] = 0x0d; a[3] = 0xb8;
    df_wr16(a + 4, sub);
    df_wr16(a + 6, (uint16_t)x);
    df_wr32(a + 8, (uint32_t)(y >> 32));
    df_wr32(a + 12, (uint32_t)y);
}

static void prefix_mask(uint8_t *m, unsigned plen, unsigned alen)
{
    memset(m, 0, 16);
    for (unsigned b = 0; b < alen; b++) {
        unsigned bits = plen > 8 * b ? plen - 8 * b : 0;
        m[b] = bits >= 8 ? 0xff : (uint8_t)(0xff << (8 - bits));
    }
}

static const uint16_t COMMON_PORTS[8] = {80, 443, 8080, 53, 22, 25, 8443, 123};

/* ---------------- 规则生成（由 (用户, 下标) 确定，流量生成时可以重算） ---------------- */

static void gen_ex(int v6, unsigned u, uint32_t i, struct df_exact_spec *x)
{
    struct rng r = rng_of(v6 ? C_EX6 : C_EX4, u, i, 0);
    uint64_t h = rnd(&r);

    memset(x, 0, sizeof(*x));
    x->family = v6 ? DF_AF_V6 : DF_AF_V4;
    if (v6) {
        v6_in(x->sip, 0x000a, &r);
        v6_in(x->dip, 0x000b, &r);
    } else {
        v4_in(x->sip, 0x0A000000u, 24, h);
        v4_in(x->dip, 0x0B000000u, 24, h >> 24);
    }
    x->sport = (uint16_t)(1024 + (h >> 48) % 64000);
    x->dport = COMMON_PORTS[rndn(&r, 8)];
    x->proto = (x->dport == 53 || x->dport == 123) ? 17 : 6;
    x->bidir = rndn(&r, 5) == 0;
}

static void mask_init(struct df_mask_spec *m)
{
    memset(m, 0, sizeof(*m));
    m->sport_hi = m->dport_hi = 0xffff;
    m->vlan_hi = 0xffff;
    m->plen_hi = 0xffff;
}

static const uint8_t PB_SMAC[6] = {0x00, 0x66, 0x77, 0x88, 0x99, 0xaa};

static void gen_mask(unsigned u, uint32_t i, struct df_mask_spec *m)
{
    static const uint8_t pl4[] = {8, 16, 20, 24, 24, 24, 24, 24, 28, 32, 32, 32};
    static const uint8_t pl6[] = {48, 56, 64, 64, 64, 64, 64, 96, 128, 128};
    struct rng r = rng_of(C_MASK, u, i, 0);
    unsigned x = rndn(&r, 1000), alen, pl;

    mask_init(m);
    if (x == 0) {               /* 0.1%：纯二层规则（以太类型 LLDP），进入 W4/W6/L2 上下文 */
        m->wide = 1;
        m->etype = 0x88cc;
        m->etype_mask = 0xffff;
        return;
    }
    m->family = rndn(&r, 100) < 20 ? DF_AF_V6 : DF_AF_V4;
    alen = m->family == DF_AF_V6 ? 16 : 4;
    if (m->family == DF_AF_V6) {
        pl = pl6[rndn(&r, sizeof(pl6))];
        v6_in(m->sip, 0x0020, &r);
    } else {
        pl = rndn(&r, 100) < 1 ? 8 : pl4[1 + rndn(&r, sizeof(pl4) - 1)];
        v4_in(m->sip, 0x14000000u, 24, rnd(&r));
    }
    prefix_mask(m->sip_mask, pl, alen);
    for (unsigned b = 0; b < alen; b++)
        m->sip[b] &= m->sip_mask[b];
    if (rnd(&r) & 1) {
        if (m->family == DF_AF_V6) {
            pl = pl6[rndn(&r, sizeof(pl6))];
            v6_in(m->dip, 0x0021, &r);
        } else {
            pl = pl4[1 + rndn(&r, sizeof(pl4) - 1)];
            v4_in(m->dip, 0x15000000u, 24, rnd(&r));
        }
        prefix_mask(m->dip_mask, pl, alen);
        for (unsigned b = 0; b < alen; b++)
            m->dip[b] &= m->dip_mask[b];
    }
    x = rndn(&r, 100);
    if (x < 60) {
        m->proto = 6;
        m->proto_mask = 0xff;
    } else if (x < 85) {
        m->proto = 17;
        m->proto_mask = 0xff;
    }
    if (rndn(&r, 100) < 20) {
        uint32_t lo = 1024 + rndn(&r, 60000), hi = lo + (1u << rndn(&r, 11)) - 1;
        m->sport_lo = (uint16_t)lo;
        m->sport_hi = (uint16_t)(hi > 65535 ? 65535 : hi);
    }
    x = rndn(&r, 100);
    if (x < 40) {
        m->dport_lo = m->dport_hi = COMMON_PORTS[rndn(&r, 8)];
    } else if (x < 70) {
        uint32_t lo = 1 + rndn(&r, 60000), hi = lo + (1u << rndn(&r, 13)) - 1;
        m->dport_lo = (uint16_t)lo;
        m->dport_hi = (uint16_t)(hi > 65535 ? 65535 : hi);
    }
    m->bidir = rndn(&r, 100) < 10;
    if (rndn(&r, 100) < 2) {    /* 约 2%：带二层/载荷长度/TCP 标志条件，每包查找 */
        m->wide = 1;
        switch (rndn(&r, 4)) {
        case 0: m->plen_lo = 1; m->plen_hi = 1500; break;
        case 1: m->tcpf = 0x10; m->tcpf_mask = 0x10; break;
        case 2: memcpy(m->smac, PB_SMAC, 6); memset(m->smac_mask, 0xff, 6); break;
        default:
            m->etype = m->family == DF_AF_V6 ? 0x86dd : 0x0800;
            m->etype_mask = 0xffff;
            break;
        }
    }
}

/* 关键字规格：大部分是 4~16 字节全掩码字面量，约 10% 带部分掩码；固定/窗口/全包三种偏移 */
static void gen_kwspec(struct rng *r, struct df_kw_spec *k, int allow_filter)
{
    static const uint16_t base_min[DF_KB_N] = {136, 72, 32, 0};   /* 保证匹配位置落在载荷内 */
    unsigned ascii = rndn(r, 10) < 3, x;

    memset(k, 0, sizeof(*k));
    k->len = (uint16_t)(rndn(r, 10) == 0 ? 17 + rndn(r, 16) : 4 + rndn(r, 13));
    for (unsigned i = 0; i < k->len; i++) {
        k->value[i] = ascii ? (uint8_t)('a' + rndn(r, 26)) : (uint8_t)rnd(r);
        k->mask[i] = 0xff;
    }
    if (rndn(r, 10) == 0) {
        unsigned np = 1 + rndn(r, k->len / 5 ? k->len / 5 : 1);
        for (unsigned j = 0; j < np; j++)
            k->mask[rndn(r, k->len)] = ascii ? 0xdf : (rnd(r) & 1 ? 0xf0 : 0x0f);
    }
    x = rndn(r, 100);
    k->base = x < 85 || !G.kw_mixed ? DF_KB_PAYLOAD : x < 90 ? DF_KB_L4 : x < 95 ? DF_KB_L3 : DF_KB_L2;
    x = rndn(r, 100);
    if (x < 30) {
        k->mode = DF_KM_FIXED;
        k->off_lo = k->off_hi = (uint16_t)(base_min[k->base] + rndn(r, 64));
    } else if (x < 60) {
        k->mode = DF_KM_WINDOW;
        k->off_lo = (uint16_t)(base_min[k->base] + rndn(r, 100));
        k->off_hi = (uint16_t)(k->off_lo + 16 + rndn(r, 300));
    } else {
        k->mode = DF_KM_ANY;
    }
    k->has_filter = 0;
    mask_init(&k->filter);
    if (allow_filter && rndn(r, 100) < 5) {
        k->has_filter = 1;
        k->filter.dport_lo = k->filter.dport_hi = COMMON_PORTS[rndn(r, 3) == 2 ? 2 : rndn(r, 2)];
    }
}

static void gen_kw(unsigned u, uint32_t i, struct df_kw_spec *k)
{
    struct rng r = rng_of(C_KW, u, i, 0);
    gen_kwspec(&r, k, 1);
}

static const char *const NPRE[8] = {"www", "api", "cdn", "m", "img", "static", "login", "mail"};
static const char *const NTLD[6] = {"com", "net", "org", "cn", "io", "com.cn"};

/* HOST/SNI：约 30% 后缀通配（*.d..），其余精确；返回规范化后的模式 */
static unsigned gen_name(unsigned cls, unsigned u, uint32_t i, char *out, size_t cap, uint8_t *match)
{
    struct rng r = rng_of(cls, u, i, 0);
    unsigned suffix = rndn(&r, 10) < 3;
    const char *pre = NPRE[rndn(&r, 8)], *tld = NTLD[rndn(&r, 6)];
    char tag = cls == C_HOST ? 'h' : 's';
    int n;

    *match = suffix ? DF_IM_SUFFIX : DF_IM_EXACT;
    if (suffix)
        n = snprintf(out, cap, "%c%u-%x.example.%s", tag, u, i, tld);
    else
        n = snprintf(out, cap, "%s.%c%u-%x.%s", pre, tag, u, i, tld);
    return n > 0 ? (unsigned)n : 0;
}

/* URL：50% 精确、40% 前缀、10% 子串 */
static unsigned gen_url(unsigned u, uint32_t i, char *out, size_t cap, uint8_t *match)
{
    static const char *const dirs[8] = {"news", "api/v1", "video", "img", "static/js", "user", "search", "dl"};
    struct rng r = rng_of(C_URL, u, i, 0);
    unsigned x = rndn(&r, 100);
    const char *pre = NPRE[rndn(&r, 8)], *tld = NTLD[rndn(&r, 6)];
    int n;

    if (x < 50) {
        *match = DF_IM_EXACT;
        n = snprintf(out, cap, "%s.u%u-%x.%s/p/%x/index.html", pre, u, i, tld, (unsigned)rndn(&r, 4096));
    } else if (x < 90) {
        *match = DF_IM_PREFIX;
        n = snprintf(out, cap, "%s.site%u-%x.%s/%s/", pre, u, i, tld, dirs[rndn(&r, 8)]);
    } else {
        /* 子串：开头 4 字节随机，避免人为制造同一锚点 */
        *match = DF_IM_SUBSTR;
        n = snprintf(out, cap, "/%c%c%c%u-%x/", 'a' + rndn(&r, 26), 'a' + rndn(&r, 26), 'a' + rndn(&r, 26), u, i);
    }
    return n > 0 ? (unsigned)n : 0;
}

/* 组合规则：A 关键字 + 目的端口；B HOST + 目的端口 80；C SNI + 非关键字 */
enum { CB_A, CB_B, CB_C };

static unsigned combo_type(unsigned u, uint32_t i)
{
    struct rng r = rng_of(C_COMBO, u, i, 0);
    unsigned x = rndn(&r, 4);
    return x < 2 ? CB_A : x == 2 ? CB_B : CB_C;
}

static uint16_t combo_port(unsigned u, uint32_t i)
{
    static const uint16_t p[4] = {80, 443, 8080, 8443};
    struct rng r = rng_of(C_COMBO, u, i, 1);
    return p[rndn(&r, 4)];
}

static void combo_kw(unsigned u, uint32_t i, struct df_kw_spec *k)
{
    struct rng r = rng_of(C_COMBO, u, i, 2);
    gen_kwspec(&r, k, 0);
}

static unsigned combo_name(unsigned u, uint32_t i, int sni, char *out, size_t cap)
{
    int n = snprintf(out, cap, "c%u-%x.combo-%s.com", u, i, sni ? "sni" : "host");
    return n > 0 ? (unsigned)n : 0;
}

static void gen_combo(unsigned u, uint32_t i, struct df_combo_spec *c)
{
    unsigned t = combo_type(u, i);
    struct df_cond *a = &c->cond[0], *b = &c->cond[1];

    c->ncond = 2;
    memset(a, 0, offsetof(struct df_cond, u));
    memset(b, 0, offsetof(struct df_cond, u));
    if (t == CB_A || t == CB_B) {
        if (t == CB_A) {
            a->type = DF_CT_KW;
            combo_kw(u, i, &a->u.kw);
        } else {
            a->type = DF_CT_HOST;
            memset(&a->u.info, 0, sizeof(a->u.info));
            a->u.info.match = DF_IM_EXACT;
            a->u.info.len = (uint16_t)combo_name(u, i, 0, a->u.info.pat, sizeof(a->u.info.pat));
        }
        b->type = DF_CT_MASK;
        mask_init(&b->u.m);
        b->u.m.proto = 6;
        b->u.m.proto_mask = 0xff;
        b->u.m.dport_lo = b->u.m.dport_hi = t == CB_A ? combo_port(u, i) : 80;
    } else {
        a->type = DF_CT_SNI;
        memset(&a->u.info, 0, sizeof(a->u.info));
        a->u.info.match = DF_IM_EXACT;
        a->u.info.len = (uint16_t)combo_name(u, i, 1, a->u.info.pat, sizeof(a->u.info.pat));
        b->type = DF_CT_KW;
        b->neg = 1;
        combo_kw(u, i, &b->u.kw);
    }
}

static void gen_action(unsigned cls, unsigned u, uint32_t i, struct df_action *a)
{
    struct rng r = rng_of(cls, u, i, 9);
    unsigned x = rndn(&r, 100);

    memset(a, 0, sizeof(*a));
    if (x < 10)
        return;                          /* 10% 丢弃 */
    a->verdict = DF_V_FWD;
    a->out = 0;
    if (x < 15)
        a->trunc = 128;                  /* 5% 截断 */
    else if (x < 20)
        a->mark = DF_MARK_SMAC;          /* 5% 标注源 MAC */
    if (cls == C_KW && rndn(&r, 5) == 0)
        a->flags |= DF_AF_BIND_DYN;      /* 20% 关键字规则命中后绑定动态规则 */
}

/* ---------------- 数据面共享状态与规则库 ---------------- */

static uint32_t G_kw_max_pkts, G_kw_max_bytes;   /* --kw-max-pkts / --kw-max-bytes */
static struct df_shared SH;
static struct df_store *ST;

struct load_res {
    int      done;
    uint64_t rules, dups, load_us, commit_us;
    uint64_t user_commit_us[DF_MAX_USER];
    double   rss_mb, hwm_mb, heap_mb;
};
static struct load_res LOADS[C_N];

static int setup_store(void)
{
    struct df_err e = {{0}};
    struct df_store_cfg sc;
    size_t qsz = rte_rcu_qsbr_get_memsize(G.nlc);
    uint64_t k4 = 0, k6 = 0;

    memset(&SH, 0, sizeof(SH));
    SH.kw_max_pkts = G_kw_max_pkts;
    SH.kw_max_bytes = G_kw_max_bytes;
    SH.nports = 1;
    snprintf(SH.port_name[0], sizeof(SH.port_name[0]), "out0");
    SH.port_up[0] = 1;
    SH.match_inner = 1;
    SH.dev_id = 1;
    SH.slot_id = 1;
    SH.sess_oui[0] = 0x02;
    SH.sess_oui[2] = 0x5e;
    SH.stats_all_hits = 1;
    SH.info_max_pkts = 4;
    SH.tcp_timeout = 300;
    SH.tcp_close_timeout = 10;
    SH.udp_timeout = 60;
    SH.nf_active_timeout = 0;
    SH.dyn_default_timeout = 300;
    SH.nworkers = G.nlc;
    SH.pcfg.vxlan_port[0] = 4789;
    SH.pcfg.n_vxlan_port = 1;
    SH.qs = rte_zmalloc("bench_qs", qsz, 64);
    if (SH.qs == NULL || rte_rcu_qsbr_init(SH.qs, G.nlc) != 0) {
        fprintf(stderr, "dfbench: rcu init failed\n");
        return -1;
    }
    /* 双向精确规则占两个 key（约 20%） */
    k4 = (uint64_t)G.users * G.n[C_EX4] * 12 / 10 + 64;
    k6 = (uint64_t)G.users * G.n[C_EX6] * 12 / 10 + 64;
    SH.exact = df_exact_create("bx", (uint32_t)k4, (uint32_t)k6, SH.qs, 0, &e);
    if (SH.exact == NULL) {
        fprintf(stderr, "dfbench: exact table: %s\n", e.msg);
        return -1;
    }
    memset(&sc, 0, sizeof(sc));
    sc.nusers = G.users;
    sc.lim.exact4 = G.n[C_EX4];
    sc.lim.exact6 = G.n[C_EX6];
    sc.lim.mask = G.n[C_MASK] + (G.prio_test ? 1001 : 0);   /* --prio-test 还要测增量提交 */
    sc.lim.kw = G.n[C_KW];
    sc.lim.host = G.n[C_HOST];
    sc.lim.url = G.n[C_URL];
    sc.lim.sni = G.n[C_SNI];
    sc.lim.combo = G.n[C_COMBO];
    sc.nworkers = G.nlc;
    sc.kw_engine = G.engine;
    sc.acl_chunk = G.acl_chunk;
    sc.socket = 0;
    df_acl_tune(G.acl_threads, G.acl_split_ns);
    ST = df_store_create(&SH, &sc, &e);
    if (ST == NULL) {
        fprintf(stderr, "dfbench: store: %s\n", e.msg);
        return -1;
    }
    return 0;
}

/* ---------------- 带掩码规则 ACL：分块与优先级调整 ---------------- */

static const char *const ACL_KIND[DF_ACL_NK] = {"N4", "N6", "W4", "W6", "L2"};

struct acl_layout {
    int      done;
    uint32_t chunks[DF_ACL_NK], rules[DF_ACL_NK];
    double   max_build_ms[DF_ACL_NK];
    struct df_acl_stats st;            /* 提交时的那次编译 */
};
static struct acl_layout AL;

struct prio_res {
    int      done;
    uint32_t n, batch;
    double   med_ms, p90_ms, max_ms, min_ms, avg_ms;
    double   avg_chunks;               /* 每次单条调整重编译的块数 */
    unsigned threads;
    double   batch_ms;
    uint32_t batch_chunks, batch_threads;
    double   batch_cpu_ms;
    double   inc_add_ms[2], inc_del_ms[2];   /* 增量提交 1 条 / 1000 条 */
    uint32_t inc_add_chunks[2], inc_del_chunks[2];
};
static struct prio_res PR;

static void acl_layout_print(const char *when)
{
    const struct df_rt *rt = SH.rt;

    df_acl_get_stats(&AL.st);
    fprintf(OUT, "  mask ACL after %s (user 0): chunk %u%s, split %s:", when,
            G.acl_chunk ? G.acl_chunk : DF_ACL_CHUNK_AUTO, G.acl_chunk ? "" : " (auto)",
            G.acl_split_ns == UINT64_MAX ? "off" : "on");
    for (unsigned k = 0; k < DF_ACL_NK; k++) {
        const struct df_acl_set *set = rt ? rt->acl[0][k] : NULL;
        double mx = 0;
        for (uint32_t i = 0; set && i < set->n; i++) {
            uint32_t nr;
            uint64_t ns;
            df_acl_chunk_info(set, i, &nr, &ns);
            mx = ns / 1e6 > mx ? ns / 1e6 : mx;
        }
        if (set && getenv("DFBENCH_ACL_CHUNKS")) {
            fprintf(OUT, "    %s chunks (rules/build ms):", ACL_KIND[k]);
            for (uint32_t i = 0; i < set->n; i++) {
                uint32_t nr;
                uint64_t ns;
                df_acl_chunk_info(set, i, &nr, &ns);
                fprintf(OUT, " %u/%.0f", nr, ns / 1e6);
            }
            fprintf(OUT, "\n");
        }
        AL.chunks[k] = set ? set->n : 0;
        AL.rules[k] = set ? set->nrules : 0;
        AL.max_build_ms[k] = mx;
        if (set)
            fprintf(OUT, " %s %u rules/%u chunks (max %.0f ms)", ACL_KIND[k], set->nrules, set->n, mx);
    }
    fprintf(OUT, "\n  last ACL build: %u chunk builds, %u splits, %u threads, wall %.0f ms, cpu %.0f ms "
            "(max chunk %.0f ms); live contexts %u\n", AL.st.jobs, AL.st.splits, AL.st.threads,
            AL.st.wall_ns / 1e6, AL.st.cpu_ns_sum / 1e6, AL.st.cpu_ns_max / 1e6, AL.st.live_ctx);
    AL.done = 1;
    fflush(OUT);
}

static int cmp_dbl_v(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}

/* 用户 0：随机挑 N 条带掩码规则逐条改优先级（每次计时），再一次批量改 B 条 */
static int prio_test(void)
{
    struct df_err e = {{0}};
    uint32_t n = G.prio_test, nb = G.prio_batch ? G.prio_batch : G.prio_test, nm = G.n[C_MASK];
    struct rng r = {mix64(G.seed ^ 0x9e1f00dull)};
    double *t = malloc(sizeof(double) * n), sum = 0;
    uint32_t *ids = malloc(sizeof(uint32_t) * nb), *ps = malloc(sizeof(uint32_t) * nb);
    uint64_t chunks = 0, runs0, t0;
    struct df_acl_stats st;

    if (t == NULL || ids == NULL || ps == NULL) {
        fprintf(stderr, "dfbench: out of memory\n");
        return -1;
    }
    fprintf(OUT, "\n-- priority adjustment (user 0, %u mask rules): %u single + 1 batch of %u --\n", nm, n, nb);
    fflush(OUT);
    df_acl_get_stats(&st);
    runs0 = st.runs;
    for (uint32_t k = 0; k < n; k++) {
        uint32_t id = G.idbase[C_MASK] + rndn(&r, nm), np = rndn(&r, 1000000);
        t0 = now_us();
        if (df_store_prio(ST, 0, id, np, &e) < 0) {
            fprintf(stderr, "dfbench: prio %u: %s\n", id, e.msg);
            return -1;
        }
        t[k] = (double)(now_us() - t0) / 1000.0;
        sum += t[k];
        df_acl_get_stats(&st);
        if (st.runs != runs0) {
            chunks += st.jobs;
            runs0 = st.runs;
            PR.threads = st.threads > PR.threads ? st.threads : PR.threads;
        }
    }
    qsort(t, n, sizeof(double), cmp_dbl_v);
    PR.n = n;
    PR.min_ms = n ? t[0] : 0;
    PR.med_ms = n ? (n % 2 ? t[n / 2] : (t[n / 2 - 1] + t[n / 2]) / 2) : 0;
    PR.p90_ms = n ? t[(n * 9) / 10 < n ? (n * 9) / 10 : n - 1] : 0;
    PR.max_ms = n ? t[n - 1] : 0;
    PR.avg_ms = n ? sum / n : 0;
    PR.avg_chunks = n ? (double)chunks / n : 0;
    for (uint32_t k = 0; k < nb; k++) {
        ids[k] = G.idbase[C_MASK] + rndn(&r, nm);
        ps[k] = rndn(&r, 1000000);
    }
    t0 = now_us();
    if (nb && df_store_prio_batch(ST, 0, ids, ps, nb, &e) < 0) {
        fprintf(stderr, "dfbench: prio batch: %s\n", e.msg);
        return -1;
    }
    PR.batch = nb;
    PR.batch_ms = (double)(now_us() - t0) / 1000.0;
    df_acl_get_stats(&st);
    PR.batch_chunks = st.jobs;
    PR.batch_threads = st.threads;
    PR.batch_cpu_ms = st.cpu_ns_sum / 1e6;
    PR.done = 1;
    fprintf(OUT, "  single: median %.1f ms, p90 %.1f ms, max %.1f ms, min %.1f ms, mean %.1f ms "
            "(%.2f chunks rebuilt on average, up to %u threads)\n", PR.med_ms, PR.p90_ms, PR.max_ms, PR.min_ms,
            PR.avg_ms, PR.avg_chunks, PR.threads);
    fprintf(OUT, "  batch of %u: %.1f ms (%u chunks rebuilt, %u threads, cpu %.0f ms)\n", nb, PR.batch_ms,
            PR.batch_chunks, PR.batch_threads, PR.batch_cpu_ms);
    fflush(OUT);
    free(t);
    free(ids);
    free(ps);
    check_rss("prio-test");
    return 0;
}

/*
 * 增量提交（--prio-test 时，在打流测量之后做，不改变测量时的分块）：用户 0 新增 1 条 / 1000 条
 * 带掩码规则并提交，再删掉并提交
 */
static int inc_commit_test(void)
{
    struct df_err e = {{0}};
    uint32_t nm = G.n[C_MASK];
    struct rng r = {mix64(G.seed ^ 0x1c0ffeeull)};
    struct df_acl_stats st;
    uint64_t t0;

    fprintf(OUT, "\n-- incremental commit (user 0, %u mask rules) --\n", nm);
    {
        static struct df_rule_in rr;
        static const uint32_t cnt[2] = {1, 1000};
        uint32_t base = G.idbase[C_N - 1] + G.n[C_N - 1] + 1000;
        for (unsigned q = 0; q < 2; q++) {
            for (uint32_t k = 0; k < cnt[q]; k++) {
                memset(&rr, 0, sizeof(rr));
                rr.rule_id = base + k;
                rr.prio = rndn(&r, 1000000);
                rr.type = DF_RT_MASK;
                gen_action(C_MASK, 0, k, &rr.act);
                gen_mask(0, rndn(&r, nm), &rr.u.m);
                if (df_store_add(ST, 0, &rr, &e) < 0) {
                    fprintf(stderr, "dfbench: add: %s\n", e.msg);
                    return -1;
                }
            }
            t0 = now_us();
            if (df_store_commit(ST, 0, &e) < 0) {
                fprintf(stderr, "dfbench: commit: %s\n", e.msg);
                return -1;
            }
            PR.inc_add_ms[q] = (double)(now_us() - t0) / 1000.0;
            df_acl_get_stats(&st);
            PR.inc_add_chunks[q] = st.jobs;
            for (uint32_t k = 0; k < cnt[q]; k++)
                df_store_del(ST, 0, base + k, &e);
            t0 = now_us();
            if (df_store_commit(ST, 0, &e) < 0) {
                fprintf(stderr, "dfbench: commit: %s\n", e.msg);
                return -1;
            }
            PR.inc_del_ms[q] = (double)(now_us() - t0) / 1000.0;
            df_acl_get_stats(&st);
            PR.inc_del_chunks[q] = st.jobs;
            fprintf(OUT, "  add %u rule(s) + commit %.1f ms (%u chunks rebuilt), delete them + commit %.1f ms "
                    "(%u chunks rebuilt)\n", cnt[q], PR.inc_add_ms[q], PR.inc_add_chunks[q], PR.inc_del_ms[q],
                    PR.inc_del_chunks[q]);
        }
        fflush(OUT);
    }
    acl_layout_print("incremental commits");
    check_rss("inc-commit");
    return 0;
}

static int load_class(unsigned c)
{
    static struct df_rule_in r;
    struct load_res *lr = &LOADS[c];
    struct df_err e = {{0}};
    uint64_t t0 = now_us(), rss, hwm;

    if (G.skip & (1u << c)) {
        fprintf(OUT, "  skipped  %-8s (--skip-rules)\n", CLS_NAME[c]);
        return 0;
    }
    for (unsigned u = 0; u < G.users; u++) {
        for (uint32_t i = 0; i < G.n[c]; i++) {
            struct rng pr = rng_of(c, u, i, 7);
            int rc;

            r.rule_id = G.idbase[c] + i;
            r.prio = rndn(&pr, 1000000);
            r.type = CLS_TYPE[c];
            gen_action(c, u, i, &r.act);
            switch (c) {
            case C_EX4: gen_ex(0, u, i, &r.u.x); break;
            case C_EX6: gen_ex(1, u, i, &r.u.x); break;
            case C_MASK: gen_mask(u, i, &r.u.m); break;
            case C_KW: gen_kw(u, i, &r.u.kw); break;
            case C_HOST: case C_SNI:
                memset(&r.u.info, 0, sizeof(r.u.info));
                r.u.info.len = (uint16_t)gen_name(c, u, i, r.u.info.pat, sizeof(r.u.info.pat), &r.u.info.match);
                break;
            case C_URL:
                memset(&r.u.info, 0, sizeof(r.u.info));
                r.u.info.len = (uint16_t)gen_url(u, i, r.u.info.pat, sizeof(r.u.info.pat), &r.u.info.match);
                break;
            default: gen_combo(u, i, &r.u.combo); break;
            }
            rc = df_store_add(ST, u, &r, &e);
            if (rc == -EEXIST && (c == C_EX4 || c == C_EX6)) {
                lr->dups++;
                continue;
            }
            if (rc < 0) {
                fprintf(stderr, "dfbench: add %s rule %u (user %u): %s\n", CLS_NAME[c], i, u, e.msg);
                return -1;
            }
            lr->rules++;
        }
    }
    lr->load_us = now_us() - t0;
    t0 = now_us();
    for (unsigned u = 0; u < G.users; u++) {
        uint64_t tu = now_us();
        if (df_store_commit(ST, u, &e) < 0) {
            fprintf(stderr, "dfbench: commit %s (user %u): %s\n", CLS_NAME[c], u, e.msg);
            return -1;
        }
        lr->user_commit_us[u] = now_us() - tu;
    }
    lr->commit_us = now_us() - t0;
    mem_read(&rss, &hwm);
    lr->rss_mb = (double)rss / 1024;
    lr->hwm_mb = (double)hwm / 1024;
    lr->heap_mb = heap_mb();
    lr->done = 1;
    fprintf(OUT, "  loaded %-8s %9" PRIu64 " rules (%" PRIu64 " dup) add %8.1f ms  commit %9.1f ms  "
            "RSS %7.0f MB  peak %7.0f MB  dpdk heap %7.0f MB\n",
            CLS_NAME[c], lr->rules, lr->dups, lr->load_us / 1000.0, lr->commit_us / 1000.0, lr->rss_mb,
            lr->hwm_mb, lr->heap_mb);
    fflush(OUT);
    if (c == C_MASK) {
        if (G.users > 1) {
            fprintf(OUT, "  mask commit per user:");
            for (unsigned u = 0; u < G.users; u++)
                fprintf(OUT, " %.1f ms", lr->user_commit_us[u] / 1000.0);
            fprintf(OUT, "\n");
        }
        acl_layout_print("commit");
    }
    check_rss(CLS_NAME[c]);
    return 0;
}

/* ---------------- 报文模板 ---------------- */

struct tmpl {
    uint16_t len;          /* mbuf 数据长度 */
    uint16_t ip_off, l4_off, pay_off, plen;
    uint8_t  family, proto;
    uint8_t  d[TMPL_MAX] __attribute__((aligned(64)));
};

struct hdrinfo {
    uint16_t ip_off, l4_off, pay_off;
};

#define OUT_SIP 0xC0000201u    /* 隧道外层 192.0.2.1 -> 192.0.2.2 */
#define OUT_DIP 0xC0000202u

/* 构造一帧；地址和端口是占位值，发送前由 patch() 按流改写 */
static uint32_t build_frame(struct pb *p, unsigned encap, unsigned v6, unsigned proto, uint8_t tcpf,
                            const uint8_t *pay, uint32_t plen, uint32_t min_len, unsigned var,
                            struct hdrinfo *hi)
{
    uint16_t l3 = v6 ? 0x86dd : 0x0800;

    pb_init(p);
    switch (encap) {
    case E_VLAN:
        pb_eth(p, 0x8100);
        pb_vlan(p, (uint16_t)(100 + var), l3);
        break;
    case E_VXLAN:
        pb_eth(p, 0x0800);
        pb_ipv4(p, 17, OUT_SIP, OUT_DIP);
        pb_udp(p, (uint16_t)(49152 + var), 4789);
        pb_vxlan(p, 100 + var);
        pb_eth(p, l3);
        break;
    case E_GRE:
        pb_eth(p, 0x0800);
        pb_ipv4(p, 47, OUT_SIP, OUT_DIP);
        pb_gre(p, 0, l3);
        break;
    case E_MPLS:
        pb_eth(p, 0x8847);
        pb_mpls(p, 1000 + var, 1);
        break;
    default:
        pb_eth(p, l3);
        break;
    }
    hi->ip_off = (uint16_t)p->n;
    if (v6)
        pb_ipv6(p, (uint8_t)proto, 1, 2);
    else
        pb_ipv4(p, (uint8_t)proto, 0x01010101u, 0x02020202u);
    hi->l4_off = (uint16_t)p->n;
    if (proto == 6)
        pb_tcp(p, 1, 2, tcpf, 0);
    else
        pb_udp(p, 1, 2);
    hi->pay_off = (uint16_t)p->n;
    if (plen)
        memcpy(pb_put(p, plen), pay, plen);
    pb_finish(p);
    while (p->n < min_len)            /* 以太网填充，不计入 IP 长度 */
        p->b[p->n++] = 0;
    return p->n;
}

static uint8_t RANDPAY[65536];

static void tmpl_fill(struct tmpl *t, const struct pb *p, const struct hdrinfo *hi, unsigned v6,
                      unsigned proto, uint32_t plen)
{
    t->len = (uint16_t)p->n;
    t->ip_off = hi->ip_off;
    t->l4_off = hi->l4_off;
    t->pay_off = hi->pay_off;
    t->plen = (uint16_t)plen;
    t->family = v6 ? DF_AF_V6 : DF_AF_V4;
    t->proto = (uint8_t)proto;
    memcpy(t->d, p->b, p->n);
}

/* 帧长（含 FCS 4 字节）为 wire 时的载荷长度 */
static uint32_t pay_for(unsigned encap, unsigned v6, unsigned proto, unsigned wire)
{
    static const unsigned enc_len[E_N] = {14, 18, 14 + 20 + 8 + 8 + 14, 14 + 20 + 4, 14 + 4};
    unsigned h = enc_len[encap] + (v6 ? 40 : 20) + (proto == 6 ? 20 : 8);
    unsigned frame = wire - 4;

    return frame > h ? frame - h : 0;
}

static struct tmpl *TG[E_N * 4][K_N][NVAR];    /* 通用模板：随机载荷 */

static inline unsigned shape_id(unsigned encap, unsigned v6, unsigned proto)
{
    return encap * 4 + v6 * 2 + (proto == 17);
}

/* 关键字模板对（576/1500 两种长度）：载荷里按规则的偏移放一个关键字 */
enum { KR_KW, KR_COMBO };
struct kwt {
    struct tmpl *t[2];
    uint8_t  ok, ref, user, encap, v6, proto;
    uint16_t dport;            /* 规则要求的目的端口，0 为不限 */
    uint32_t rule;
};
static struct kwt KWT[KWT_N];
static unsigned KWT_SPLIT;     /* [0, KWT_SPLIT) 为关键字规则，其余为组合规则 A 的关键字原子 */

static int place_kw(struct tmpl *t, const struct df_kw_spec *k, struct rng *r)
{
    uint32_t base, lo, hi, pay_end = (uint32_t)t->pay_off + t->plen, pos;

    switch (k->base) {
    case DF_KB_L2: base = 0; break;
    case DF_KB_L3: base = t->ip_off; break;
    case DF_KB_L4: base = t->l4_off; break;
    default: base = t->pay_off; break;
    }
    if (pay_end < (uint32_t)t->pay_off + k->len)
        return -1;
    /* 起点（相对基准）的可行区间：落在载荷内 */
    lo = t->pay_off - base;
    hi = pay_end - k->len - base;
    if (k->mode == DF_KM_FIXED) {
        if (k->off_lo < lo || k->off_lo > hi)
            return -1;
        pos = k->off_lo;
    } else if (k->mode == DF_KM_WINDOW) {
        uint32_t a = k->off_lo > lo ? k->off_lo : lo, b = k->off_hi < hi ? k->off_hi : hi;
        if (a > b)
            return -1;
        pos = a + rndn(r, b - a + 1);
    } else {
        pos = lo + rndn(r, hi - lo + 1);
    }
    for (unsigned i = 0; i < k->len; i++) {
        uint8_t m = k->mask[i];
        t->d[base + pos + i] = (uint8_t)((k->value[i] & m) | (t->d[base + pos + i] & (uint8_t)~m));
    }
    return 0;
}

static unsigned pick_encap(struct rng *r)
{
    unsigned x = rndn(r, 1000);
    return x < 100 ? E_VLAN : x < 120 ? E_VXLAN : x < 130 ? E_GRE : x < 140 ? E_MPLS : E_PLAIN;
}

static int build_templates(void)
{
    static struct pb p;
    struct hdrinfo hi;
    struct rng r = {G.seed ^ 0x7e3b1a9du};
    size_t ntg = 0, nkw = 0;

    for (size_t i = 0; i < sizeof(RANDPAY); i++)
        RANDPAY[i] = (uint8_t)rnd(&r);
    for (unsigned enc = 0; enc < E_N; enc++)
        for (unsigned v6 = 0; v6 < 2; v6++)
            for (unsigned pr = 0; pr < 2; pr++) {
                unsigned proto = pr ? 17 : 6, sid = shape_id(enc, v6, proto);
                for (unsigned k = 0; k < K_N; k++)
                    for (unsigned v = 0; v < NVAR; v++) {
                        uint32_t plen = pay_for(enc, v6, proto, K_WIRE[k]);
                        struct tmpl *t = aligned_alloc(64, sizeof(*t));
                        if (t == NULL)
                            return -1;
                        if (k == K_SMALL && proto == 6)
                            plen = 0;          /* 纯 ACK */
                        build_frame(&p, enc, v6, proto, plen ? 0x18 : 0x10,
                                    RANDPAY + rndn(&r, sizeof(RANDPAY) - 1600), plen, 60, v, &hi);
                        tmpl_fill(t, &p, &hi, v6, proto, plen);
                        TG[sid][k][v] = t;
                        ntg++;
                    }
            }
    /* 关键字模板：3/4 对应关键字规则，1/4 对应组合规则 A 的关键字原子 */
    KWT_SPLIT = G.n[C_COMBO] ? KWT_N * 3 / 4 : KWT_N;
    if (G.n[C_KW] == 0)
        KWT_SPLIT = 0;
    for (unsigned t = 0; t < KWT_N; t++) {
        struct kwt *w = &KWT[t];
        struct df_kw_spec ks;

        memset(w, 0, sizeof(*w));
        w->user = (uint8_t)(t % G.users);
        w->encap = (uint8_t)pick_encap(&r);
        w->v6 = rndn(&r, 10) == 0;
        if (t < KWT_SPLIT) {
            w->ref = KR_KW;
            w->rule = rndn(&r, G.n[C_KW]);
            gen_kw(w->user, w->rule, &ks);
            w->proto = ks.has_filter || rndn(&r, 5) ? 6 : 17;
            w->dport = ks.has_filter ? ks.filter.dport_lo : 0;
        } else {
            unsigned tries = 0;
            if (G.n[C_COMBO] == 0)
                continue;
            w->ref = KR_COMBO;
            do {
                w->rule = rndn(&r, G.n[C_COMBO]);
            } while (combo_type(w->user, w->rule) != CB_A && ++tries < 64);
            if (combo_type(w->user, w->rule) != CB_A)
                continue;
            combo_kw(w->user, w->rule, &ks);
            w->proto = 6;
            w->dport = combo_port(w->user, w->rule);
        }
        w->ok = 1;
        for (unsigned k = 0; k < 2; k++) {
            uint32_t plen = pay_for(w->encap, w->v6, w->proto, K_WIRE[K_MID + k]);
            struct tmpl *tp = aligned_alloc(64, sizeof(*tp));
            if (tp == NULL)
                return -1;
            build_frame(&p, w->encap, w->v6, w->proto, 0x18, RANDPAY + rndn(&r, sizeof(RANDPAY) - 1600),
                        plen, 60, t % NVAR, &hi);
            tmpl_fill(tp, &p, &hi, w->v6, w->proto, plen);
            if (place_kw(tp, &ks, &r) < 0)
                w->ok = 0;
            w->t[k] = tp;
            nkw++;
        }
    }
    fprintf(OUT, "  templates: %zu generic + %zu keyword-bearing\n", ntg, nkw);
    return 0;
}

/* ---------------- 流 ---------------- */

struct flow {
    uint8_t  cip[16], sip[16];    /* 客户端 / 服务端（匹配层） */
    uint16_t cport, sport;
    uint8_t  v6, proto, encap, app;
    uint8_t  cls, user;
    uint16_t kwt;                 /* 关键字模板下标 + 1，0 为无 */
    uint32_t rule;                /* HOST/URL/SNI/组合：规则下标 */
};

static void miss_tuple(struct flow *f, struct rng *r)
{
    if (f->v6) {
        v6_in(f->cip, 0x0100, r);
        v6_in(f->sip, 0x0198, r);
    } else {
        v4_in(f->cip, 0x64400000u, 22, rnd(r));
        v4_in(f->sip, 0xC6120000u, 17, rnd(r));
    }
    f->cport = (uint16_t)(1024 + rndn(r, 64000));
}

static void rand_in(uint8_t *a, const uint8_t *v, const uint8_t *m, unsigned alen, struct rng *r)
{
    uint64_t x = rnd(r), y = rnd(r);

    for (unsigned b = 0; b < alen; b++) {
        uint8_t rb = (uint8_t)(b < 8 ? x >> (8 * b) : y >> (8 * (b - 8)));
        a[b] = (uint8_t)((v[b] & m[b]) | (rb & (uint8_t)~m[b]));
    }
}

static uint16_t rand_range(uint16_t lo, uint16_t hi, struct rng *r)
{
    return (uint16_t)(lo + rndn(r, (uint32_t)hi - lo + 1));
}

static void flow_from_mask(struct flow *f, unsigned u, uint32_t i, struct rng *r)
{
    struct df_mask_spec m;
    unsigned alen;

    gen_mask(u, i, &m);
    if (m.family == 0) {               /* 纯二层规则不会命中 IP 流量：按未命中处理 */
        f->cls = H_N;
        miss_tuple(f, r);
        f->proto = 6;
        f->sport = 443;
        return;
    }
    f->v6 = m.family == DF_AF_V6;
    alen = f->v6 ? 16 : 4;
    rand_in(f->cip, m.sip, m.sip_mask, alen, r);
    if (m.dip_mask[0] == 0) {             /* 目的地址不限：取掩码规则的目的地址空间 */
        if (f->v6)
            v6_in(f->sip, 0x0021, r);
        else
            v4_in(f->sip, 0x15000000u, 24, rnd(r));
    } else {
        rand_in(f->sip, m.dip, m.dip_mask, alen, r);
    }
    f->proto = m.proto_mask ? m.proto : 6;
    if (f->proto != 6 && f->proto != 17)
        f->proto = 6;
    f->cport = m.sport_lo == 0 && m.sport_hi == 0xffff ? (uint16_t)(1024 + rndn(r, 64000))
                                                      : rand_range(m.sport_lo, m.sport_hi, r);
    f->sport = m.dport_lo == 0 && m.dport_hi == 0xffff ? COMMON_PORTS[rndn(r, 3)]
                                                      : rand_range(m.dport_lo, m.dport_hi, r);
}

/* 由全局流号确定一条流（每个 worker 独立生成，不需要共享） */
static void gen_flow(uint64_t j, struct flow *f)
{
    struct rng r = {mix64(G.seed ^ 0x5eedf10full ^ (j * 0x9E3779B97F4A7C15ull))};
    double x = (double)(rnd(&r) >> 11) * (1.0 / 9007199254740992.0), acc = 0;
    unsigned cls = H_N;

    memset(f, 0, sizeof(*f));
    for (unsigned c = 0; c < H_N; c++) {
        acc += G.hit[c];
        if (x < acc) {
            cls = c;
            break;
        }
    }
    f->cls = (uint8_t)cls;
    f->user = (uint8_t)rndn(&r, G.users);
    f->encap = (uint8_t)pick_encap(&r);
    f->v6 = rndn(&r, 10) == 0;
    f->proto = rndn(&r, 5) ? 6 : 17;
    miss_tuple(f, &r);
    f->sport = f->proto == 6 ? (rndn(&r, 10) < 3 ? 80 : 443) : COMMON_PORTS[3 + 4 * rndn(&r, 2)];

    switch (cls) {
    case H_EXACT: {
        uint32_t n4 = G.n[C_EX4], n6 = G.n[C_EX6];
        struct df_exact_spec xs;
        int v6 = rndn(&r, n4 + n6) >= n4;
        uint32_t i = rndn(&r, v6 ? n6 : n4);
        if (n4 + n6 == 0)
            break;
        gen_ex(v6, f->user, i, &xs);
        f->v6 = (uint8_t)v6;
        memcpy(f->cip, xs.sip, 16);
        memcpy(f->sip, xs.dip, 16);
        f->cport = xs.sport;
        f->sport = xs.dport;
        f->proto = xs.proto;
        break;
    }
    case H_MASK:
        if (G.n[C_MASK])
            flow_from_mask(f, f->user, rndn(&r, G.n[C_MASK]), &r);
        break;
    case H_KW:
        if (KWT_SPLIT) {
            unsigned t = rndn(&r, KWT_SPLIT);
            if (KWT[t].ok) {
                f->kwt = (uint16_t)(t + 1);
                f->user = KWT[t].user;
                f->encap = KWT[t].encap;
                f->v6 = KWT[t].v6;
                f->proto = KWT[t].proto;
                miss_tuple(f, &r);
                f->sport = KWT[t].dport ? KWT[t].dport : (f->proto == 6 ? 443 : 53);
            }
        }
        break;
    case H_HOST: case H_URL: case H_SNI: {
        unsigned rc = cls == H_HOST ? C_HOST : cls == H_URL ? C_URL : C_SNI;
        if (G.n[rc] == 0)
            break;
        f->proto = 6;
        f->rule = rndn(&r, G.n[rc]);
        f->sport = cls == H_SNI ? 443 : 80;
        break;
    }
    case H_COMBO: {
        unsigned tries = 0, t;
        if (G.n[C_COMBO] == 0)
            break;
        f->proto = 6;
        do {
            f->rule = rndn(&r, G.n[C_COMBO]);
            t = combo_type(f->user, f->rule);
        } while (t == CB_A && KWT_SPLIT == KWT_N && ++tries < 16);
        if (t == CB_A) {
            unsigned k;
            if (KWT_SPLIT == KWT_N)
                break;
            k = KWT_SPLIT + rndn(&r, KWT_N - KWT_SPLIT);
            if (!KWT[k].ok)
                break;
            f->kwt = (uint16_t)(k + 1);
            f->user = KWT[k].user;
            f->rule = KWT[k].rule;
            f->encap = KWT[k].encap;
            f->v6 = KWT[k].v6;
            miss_tuple(f, &r);
            f->sport = KWT[k].dport;
        } else {
            f->sport = t == CB_B ? 80 : 443;
        }
        break;
    }
    default:
        break;
    }
    if (f->proto == 6) {
        if (cls == H_HOST || cls == H_URL)
            f->app = APP_HTTP;
        else if (cls == H_SNI)
            f->app = APP_TLS;
        else if (cls == H_COMBO && !f->kwt)
            f->app = combo_type(f->user, f->rule) == CB_B ? APP_HTTP : APP_TLS;
        else
            f->app = rndn(&r, 10) < 3 ? APP_HTTP : APP_TLS;
    }
}

/* 按方向改写匹配层五元组 */
static inline void patch(uint8_t *d, uint16_t ip_off, uint16_t l4_off, uint8_t fam, const struct flow *f,
                         unsigned dir)
{
    const uint8_t *s = dir ? f->sip : f->cip, *a = dir ? f->cip : f->sip;
    uint16_t sp = dir ? f->sport : f->cport, dp = dir ? f->cport : f->sport;
    uint8_t *ip = d + ip_off, *l4 = d + l4_off;

    if (fam == DF_AF_V6) {
        memcpy(ip + 8, s, 16);
        memcpy(ip + 24, a, 16);
    } else {
        memcpy(ip + 12, s, 4);
        memcpy(ip + 16, a, 4);
    }
    l4[0] = (uint8_t)(sp >> 8);
    l4[1] = (uint8_t)sp;
    l4[2] = (uint8_t)(dp >> 8);
    l4[3] = (uint8_t)dp;
}

/* 建流阶段的首包内容：HTTP 请求或 TLS ClientHello */
static uint32_t app_payload(const struct flow *f, uint64_t j, uint8_t *out, size_t cap)
{
    struct rng r = {mix64(G.seed ^ 0xa99ull ^ j)};
    char host[300], path[800];
    unsigned cls = f->cls;
    uint8_t match;
    int n;

    host[0] = '\0';
    snprintf(path, sizeof(path), "/i/%x.html", (unsigned)rndn(&r, 1u << 20));
    if (cls == H_HOST) {
        gen_name(C_HOST, f->user, f->rule, host, sizeof(host), &match);
        if (match == DF_IM_SUFFIX) {
            char t[300];
            snprintf(t, sizeof(t), "%s.%s", NPRE[rndn(&r, 8)], host);
            snprintf(host, sizeof(host), "%s", t);
        }
    } else if (cls == H_SNI) {
        gen_name(C_SNI, f->user, f->rule, host, sizeof(host), &match);
        if (match == DF_IM_SUFFIX) {
            char t[300];
            snprintf(t, sizeof(t), "a.%s", host);
            snprintf(host, sizeof(host), "%s", t);
        }
    } else if (cls == H_URL) {
        char u[700];
        const char *slash;
        gen_url(f->user, f->rule, u, sizeof(u), &match);
        if (match == DF_IM_SUBSTR) {
            snprintf(host, sizeof(host), "www.q%x.example.com", (unsigned)rndn(&r, 1u << 24));
            snprintf(path, sizeof(path), "/x%.700s%x", u, (unsigned)rndn(&r, 4096));
        } else {
            slash = strchr(u, '/');
            snprintf(host, sizeof(host), "%.*s", (int)(slash ? slash - u : (long)strlen(u)), u);
            snprintf(path, sizeof(path), "%.700s%s", slash ? slash : "/", match == DF_IM_PREFIX ? "item/42" : "");
        }
    } else if (cls == H_COMBO && !f->kwt) {
        combo_name(f->user, f->rule, f->app == APP_TLS, host, sizeof(host));
    }
    if (host[0] == '\0')
        snprintf(host, sizeof(host), "%s.n%x.miss-%x.org", NPRE[rndn(&r, 8)], (unsigned)rndn(&r, 1u << 24),
                 (unsigned)rndn(&r, 256));
    if (f->app == APP_TLS)
        return tls_client_hello(out, host, 100 + rndn(&r, 400));
    n = snprintf((char *)out, cap,
                 "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) dfbench/1.0\r\n"
                 "Accept: text/html,application/xhtml+xml,*/*;q=0.8\r\nAccept-Language: zh-CN,zh;q=0.9\r\n"
                 "Cookie: sid=%016" PRIx64 "%016" PRIx64 "\r\nConnection: keep-alive\r\n\r\n",
                 path, host, rnd(&r), rnd(&r));
    return n > 0 && (size_t)n < cap ? (uint32_t)n : 0;
}

/* ---------------- worker 上下文 ---------------- */

struct acc {
    uint64_t pkts, wire_bytes, c_alloc, c_copy, c_work, tsc, nombuf;
};

struct wctx {
    unsigned            idx, lcore, nw;
    struct df_worker   *w;
    struct rte_mempool *mp;
    struct flow        *flows;
    uint32_t            nflows, flows_cap;
    uint32_t           *stream;
    uint32_t            smask, spos;
    uint64_t            gid_base, gid_step;
    uint64_t            tx_pkts;
    uint64_t            setup_us;
    uint32_t            flow_count;
    struct acc          warm[3];
    struct acc          win[MAX_WIN];
    struct df_wstats    s0, s1;
    char                err[256];
};

static struct wctx WC[MAX_LC];

static struct {
    uint32_t ready, done;
    uint64_t t0;
    uint64_t win_tsc;
    unsigned nwin;
} CTL;

static uint16_t bench_tx(void *ctx, uint16_t port, struct rte_mbuf **m, uint16_t n)
{
    struct wctx *wc = ctx;

    (void)port;
    wc->tx_pkts += n;
    rte_pktmbuf_free_bulk(m, n);
    return n;
}

static void gen_stream(struct wctx *wc)
{
    struct rng r = {mix64(G.seed ^ 0x57e4ull ^ wc->gid_base)};
    uint32_t th_small = (uint32_t)(G.kw_w[K_SMALL] * 65536.0);
    uint32_t th_mid = (uint32_t)((G.kw_w[K_SMALL] + G.kw_w[K_MID]) * 65536.0);

    for (uint32_t k = 0; k <= wc->smask; k++) {
        uint64_t x = rnd(&r);
        uint32_t fi = (uint32_t)(((x & 0xffffffffu) * (uint64_t)wc->nflows) >> 32);
        uint32_t ks = (uint32_t)(x >> 32) & 0xffff, kind = ks < th_small ? K_SMALL : ks < th_mid ? K_MID : K_BIG;
        uint32_t d80 = ((x >> 48) & 0xff) < 205;
        uint32_t dir = kind == K_SMALL ? !d80 : d80;   /* 小包多为客户端 ACK，大包多为服务端数据 */
        uint32_t var = (uint32_t)(x >> 60) & (NVAR - 1);
        wc->stream[k] = fi | (kind << 24) | (dir << 26) | (var << 27);
    }
    wc->spos = 0;
}

/* 稳态一批：取 mbuf、拷贝模板并改写、处理；分段计时 */
static inline void steady_burst(struct wctx *wc, struct acc *a)
{
    struct rte_mbuf *m[BURST];
    uint64_t t0 = rte_rdtsc(), t1, t2, t3, wb = 0;

    if (DF_UNLIKELY(rte_pktmbuf_alloc_bulk(wc->mp, m, BURST) != 0)) {
        a->nombuf++;
        return;
    }
    t1 = rte_rdtsc();
    for (unsigned i = 0; i < BURST; i++) {
        uint32_t s = wc->stream[wc->spos++ & wc->smask];
        const struct flow *f = &wc->flows[s & ((1u << FLOW_IDX_BITS) - 1)];
        unsigned kind = (s >> 24) & 3, dir = (s >> 26) & 1;
        const struct tmpl *t;
        uint8_t *d = rte_pktmbuf_mtod(m[i], uint8_t *);
        struct df_mbuf_priv *pv = rte_mbuf_to_priv(m[i]);

        if (f->kwt && kind != K_SMALL)
            t = KWT[f->kwt - 1].t[kind - K_MID];
        else
            t = TG[shape_id(f->encap, f->v6, f->proto)][kind][s >> 27];
        rte_memcpy(d, t->d, t->len);
        patch(d, t->ip_off, t->l4_off, t->family, f, dir);
        m[i]->data_len = t->len;
        m[i]->pkt_len = t->len;
        pv->magic = 0;
        wb += t->len + 4u + 20u;
    }
    t2 = rte_rdtsc();
    df_worker_process(wc->w, m, BURST, 0);
    df_worker_tick(wc->w);
    t3 = rte_rdtsc();
    a->pkts += BURST;
    a->wire_bytes += wb;
    a->c_alloc += t1 - t0;
    a->c_copy += t2 - t1;
    a->c_work += t3 - t2;
}

/* 建流：第 0 轮 SYN（UDP 首包），第 1 轮 SYN-ACK（UDP 回包），第 2 轮 TCP 首个数据包 */
static void warm_round(struct wctx *wc, unsigned round, struct acc *a)
{
    static __thread struct pb p;
    static __thread uint8_t pay[2048];
    uint64_t start = rte_rdtsc();

    for (uint32_t base = 0; base < wc->nflows; base += BURST) {
        struct rte_mbuf *m[BURST];
        uint32_t n = 0;
        uint64_t t0 = rte_rdtsc(), t1, t2;

        for (uint32_t i = base; i < base + BURST && i < wc->nflows; i++) {
            const struct flow *f = &wc->flows[i];
            struct hdrinfo hi;
            uint32_t plen = 0;
            unsigned dir = round == 1;
            uint8_t tcpf = round == 0 ? 0x02 : round == 1 ? 0x12 : 0x18;
            struct rte_mbuf *mb;

            if (round == 2 && f->proto != 6)
                continue;
            if (f->proto == 17) {
                plen = pay_for(f->encap, f->v6, 17, 200);
                memcpy(pay, RANDPAY + (i * 131) % 60000, plen);
            } else if (round == 2) {
                plen = app_payload(f, wc->gid_base + (uint64_t)i * wc->gid_step, pay, sizeof(pay));
            }
            mb = rte_pktmbuf_alloc(wc->mp);
            if (mb == NULL) {
                a->nombuf++;
                continue;
            }
            build_frame(&p, f->encap, f->v6, f->proto, tcpf, pay, plen, 60, i % NVAR, &hi);
            patch(p.b, hi.ip_off, hi.l4_off, f->v6 ? DF_AF_V6 : DF_AF_V4, f, dir);
            memcpy(rte_pktmbuf_mtod(mb, uint8_t *), p.b, p.n);
            mb->data_len = mb->pkt_len = (uint16_t)p.n;
            ((struct df_mbuf_priv *)rte_mbuf_to_priv(mb))->magic = 0;
            a->wire_bytes += p.n + 24u;
            m[n++] = mb;
        }
        if (n == 0)
            continue;
        t1 = rte_rdtsc();
        df_worker_process(wc->w, m, (uint16_t)n, 0);
        df_worker_tick(wc->w);
        t2 = rte_rdtsc();
        a->pkts += n;
        a->c_copy += t1 - t0;
        a->c_work += t2 - t1;
    }
    a->tsc = rte_rdtsc() - start;
}

static int lcore_main(void *arg)
{
    struct wctx *wc = arg;
    struct df_err e = {{0}};
    struct df_worker_cfg cfg;
    uint64_t t0 = now_us(), start, go;
    struct acc dummy;

    /* 生成本 worker 的流（RSS 分流模式下取全局流号 idx, idx+nw, ...）和报文序列 */
    for (uint32_t i = 0; i < wc->nflows; i++)
        gen_flow(wc->gid_base + (uint64_t)i * wc->gid_step, &wc->flows[i]);
    gen_stream(wc);
    memset(&cfg, 0, sizeof(cfg));
    cfg.id = wc->idx;
    cfg.socket = (int)rte_socket_id();
    cfg.flow_capacity = wc->nflows + wc->nflows / 4 + 1024;
    cfg.mp = wc->mp;
    cfg.nf_ring_size = 0;
    cfg.reasm_bufs = 4096;
    cfg.tx_fn = bench_tx;
    cfg.tx_ctx = wc;
    cfg.manual_time = 1;
    wc->w = df_worker_create(&SH, &cfg, &e);
    if (wc->w == NULL) {
        snprintf(wc->err, sizeof(wc->err), "worker create: %.200s", e.msg);
        __atomic_fetch_add(&CTL.ready, 1, __ATOMIC_RELEASE);
        __atomic_fetch_add(&CTL.done, 1, __ATOMIC_RELEASE);
        return -1;
    }
    df_worker_set_time(wc->w, 1000);
    wc->setup_us = now_us() - t0;

    memset(wc->warm, 0, sizeof(wc->warm));
    for (unsigned r = 0; r < 3; r++)
        warm_round(wc, r, &wc->warm[r]);
    /* 稳态预热：跑一遍报文序列，至少 0.3 秒、最多 2 秒 */
    memset(&dummy, 0, sizeof(dummy));
    start = rte_rdtsc();
    while ((dummy.pkts < (uint64_t)wc->smask + 1 || rte_rdtsc() - start < G.hz * 3 / 10) &&
           rte_rdtsc() - start < G.hz * 2)
        steady_burst(wc, &dummy);
    __atomic_fetch_add(&CTL.ready, 1, __ATOMIC_RELEASE);

    /* 等所有 worker 预热完，统一开始计时 */
    while ((go = __atomic_load_n(&CTL.t0, __ATOMIC_ACQUIRE)) == 0)
        steady_burst(wc, &dummy);
    while (rte_rdtsc() < go)
        steady_burst(wc, &dummy);
    wc->s0 = *df_worker_stats(wc->w);
    for (unsigned k = 0; k < CTL.nwin; k++) {
        uint64_t end = go + (uint64_t)(k + 1) * CTL.win_tsc, ws = rte_rdtsc();
        struct acc *a = &wc->win[k];

        memset(a, 0, sizeof(*a));
        while (rte_rdtsc() < end)
            steady_burst(wc, a);
        a->tsc = rte_rdtsc() - ws;
    }
    wc->s1 = *df_worker_stats(wc->w);
    df_worker_stats_flush(wc->w);
    wc->flow_count = df_flow_count(df_worker_flows(wc->w));
    __atomic_fetch_add(&CTL.done, 1, __ATOMIC_RELEASE);
    return 0;
}

/* ---------------- 一次测量 ---------------- */

struct run_res {
    char     label[64];
    unsigned nw;
    uint32_t flows_per_worker;
    unsigned nwin;
    double   mpps_total[MAX_WIN];      /* 所有 worker 合计 */
    double   cyc_total[MAX_WIN], cyc_alloc[MAX_WIN], cyc_copy[MAX_WIN], cyc_work[MAX_WIN];
    double   gbps[MAX_WIN];
    double   avg_wire;
    double   m_mpps, m_cyc_total, m_cyc_alloc, m_cyc_copy, m_cyc_work, m_gbps;
    double   warm_cyc[3], warm_pkts[3], warm_gen[3];
    uint64_t flows;
    struct df_wstats st;               /* 测量窗口内的增量，所有 worker 合计 */
    uint64_t hits[DF_RT_NTYPES];       /* 规则命中包数（按规则类型，含组合原子） */
    double   rss_mb, hwm_mb;
    uint64_t setup_us_max;
};

#define MAX_RUNS 32
static struct run_res RUNS[MAX_RUNS];
static unsigned NRUNS;

static void stats_delta(struct df_wstats *acc, const struct df_wstats *a, const struct df_wstats *b)
{
    const uint64_t *pa = (const uint64_t *)a, *pb2 = (const uint64_t *)b;
    uint64_t *po = (uint64_t *)acc;

    for (size_t i = 0; i < sizeof(*a) / sizeof(uint64_t); i++)
        po[i] += pb2[i] - pa[i];
}

static void clear_rule_counters(void)
{
    for (unsigned u = 0; u < G.users; u++)
        memset(SH.u[u].cnt, 0, sizeof(struct df_rule_cnt) * ((size_t)SH.u[u].max_rules + 1));
}

static void sum_rule_hits(uint64_t *hits)
{
    for (unsigned u = 0; u < G.users; u++) {
        const struct df_user_sh *us = &SH.u[u];
        for (uint32_t i = 1; i <= us->max_rules; i++)
            if (us->cnt[i].pkts && us->meta[i].type < DF_RT_NTYPES)
                hits[us->meta[i].type] += us->cnt[i].pkts;
    }
}

static int run_config(const char *label, unsigned nw)
{
    struct run_res *rr = &RUNS[NRUNS];
    uint64_t rss, hwm;

    if (NRUNS >= MAX_RUNS)
        return -1;
    memset(rr, 0, sizeof(*rr));
    snprintf(rr->label, sizeof(rr->label), "%s", label);
    rr->nw = nw;
    rr->nwin = G.repeat;
    memset(&CTL, 0, sizeof(CTL));
    CTL.nwin = G.repeat;
    CTL.win_tsc = (uint64_t)(G.seconds * (double)G.hz);
    clear_rule_counters();
    for (unsigned w = 0; w < nw; w++) {
        struct wctx *wc = &WC[w];
        uint32_t s = 1;

        wc->nw = nw;
        wc->tx_pkts = 0;
        wc->err[0] = '\0';
        if (G.per_worker) {
            wc->nflows = G.flows;
            wc->gid_base = (uint64_t)w * G.flows;
            wc->gid_step = 1;
        } else {
            wc->nflows = (G.flows - w + nw - 1) / nw;
            wc->gid_base = w;
            wc->gid_step = nw;
        }
        if (wc->nflows == 0)
            wc->nflows = 1;
        while (s < wc->nflows * 4u && s < (1u << 24))
            s <<= 1;
        if (s < 65536)
            s = 65536;
        wc->smask = s - 1;
    }
    rr->flows_per_worker = WC[0].nflows;
    fprintf(OUT, "\n== %s: %u worker(s) on lcore", label, nw);
    for (unsigned w = 0; w < nw; w++)
        fprintf(OUT, " %u", WC[w].lcore);
    fprintf(OUT, ", %u flows/worker, %u x %.1f s windows ==\n", WC[0].nflows, G.repeat, G.seconds);
    fflush(OUT);
    for (unsigned w = 0; w < nw; w++)
        if (rte_eal_remote_launch(lcore_main, &WC[w], WC[w].lcore) != 0) {
            fprintf(stderr, "dfbench: cannot launch on lcore %u\n", WC[w].lcore);
            return -1;
        }
    while (__atomic_load_n(&CTL.ready, __ATOMIC_ACQUIRE) < nw)
        usleep(2000);
    for (unsigned w = 0; w < nw; w++)
        if (WC[w].err[0]) {
            fprintf(stderr, "dfbench: worker %u: %s\n", w, WC[w].err);
            while (__atomic_load_n(&CTL.done, __ATOMIC_ACQUIRE) < nw) {
                __atomic_store_n(&CTL.t0, rte_rdtsc(), __ATOMIC_RELEASE);
                usleep(2000);
            }
            rte_eal_mp_wait_lcore();
            return -1;
        }
    check_rss("warmup");
    __atomic_store_n(&CTL.t0, rte_rdtsc() + G.hz / 20, __ATOMIC_RELEASE);
    while (__atomic_load_n(&CTL.done, __ATOMIC_ACQUIRE) < nw)
        usleep(5000);
    rte_eal_mp_wait_lcore();

    /* 汇总 */
    for (unsigned k = 0; k < G.repeat; k++) {
        double pk = 0, ct = 0, ca = 0, cc = 0, cw = 0, gb = 0, mp = 0;
        for (unsigned w = 0; w < nw; w++) {
            const struct acc *a = &WC[w].win[k];
            double secs = (double)a->tsc / (double)G.hz;
            pk += (double)a->pkts;
            ct += (double)a->tsc;
            ca += (double)a->c_alloc;
            cc += (double)a->c_copy;
            cw += (double)a->c_work;
            if (secs > 0) {
                mp += (double)a->pkts / secs / 1e6;
                gb += (double)a->wire_bytes * 8 / secs / 1e9;
            }
        }
        rr->mpps_total[k] = mp;
        rr->gbps[k] = gb;
        rr->cyc_total[k] = pk ? ct / pk : 0;
        rr->cyc_alloc[k] = pk ? ca / pk : 0;
        rr->cyc_copy[k] = pk ? cc / pk : 0;
        rr->cyc_work[k] = pk ? cw / pk : 0;
    }
    rr->m_mpps = median(rr->mpps_total, G.repeat);
    rr->m_gbps = median(rr->gbps, G.repeat);
    rr->m_cyc_total = median(rr->cyc_total, G.repeat);
    rr->m_cyc_alloc = median(rr->cyc_alloc, G.repeat);
    rr->m_cyc_copy = median(rr->cyc_copy, G.repeat);
    rr->m_cyc_work = median(rr->cyc_work, G.repeat);
    {
        double wb = 0, pk = 0;
        for (unsigned w = 0; w < nw; w++)
            for (unsigned k = 0; k < G.repeat; k++) {
                wb += (double)WC[w].win[k].wire_bytes;
                pk += (double)WC[w].win[k].pkts;
            }
        rr->avg_wire = pk ? wb / pk - 20 : 0;     /* 去掉前导码和帧间隙 */
    }
    for (unsigned r = 0; r < 3; r++) {
        double pk = 0, cw = 0, cg = 0;
        for (unsigned w = 0; w < nw; w++) {
            pk += (double)WC[w].warm[r].pkts;
            cw += (double)WC[w].warm[r].c_work;
            cg += (double)WC[w].warm[r].c_copy;
        }
        rr->warm_pkts[r] = pk;
        rr->warm_cyc[r] = pk ? cw / pk : 0;
        rr->warm_gen[r] = pk ? cg / pk : 0;
    }
    for (unsigned w = 0; w < nw; w++) {
        stats_delta(&rr->st, &WC[w].s0, &WC[w].s1);
        rr->flows += WC[w].flow_count;
        if (WC[w].setup_us > rr->setup_us_max)
            rr->setup_us_max = WC[w].setup_us;
    }
    sum_rule_hits(rr->hits);
    mem_read(&rss, &hwm);
    rr->rss_mb = (double)rss / 1024;
    rr->hwm_mb = (double)hwm / 1024;
    for (unsigned w = 0; w < nw; w++) {
        df_worker_free(WC[w].w);
        WC[w].w = NULL;
    }
    NRUNS++;

    fprintf(OUT, "  warmup: new-flow pkt %.0f cyc (%.0f pkts, %.1f s), 2nd pkt %.0f cyc (%.1f s), "
            "1st data pkt %.0f cyc (%.0f pkts, %.1f s); flows in tables %" PRIu64 "; setup %.1f s\n",
            rr->warm_cyc[0], rr->warm_pkts[0], (double)WC[0].warm[0].tsc / (double)G.hz, rr->warm_cyc[1],
            (double)WC[0].warm[1].tsc / (double)G.hz, rr->warm_cyc[2], rr->warm_pkts[2],
            (double)WC[0].warm[2].tsc / (double)G.hz, rr->flows, (double)rr->setup_us_max / 1e6);
    for (unsigned k = 0; k < G.repeat; k++)
        fprintf(OUT, "  window %u: %7.3f Mpps total  %6.2f Gbps  cyc/pkt total %6.0f = alloc %4.0f + "
                "memcpy %4.0f + worker %6.0f\n",
                k, rr->mpps_total[k], rr->gbps[k], rr->cyc_total[k], rr->cyc_alloc[k], rr->cyc_copy[k],
                rr->cyc_work[k]);
    fprintf(OUT, "  median: %.3f Mpps total (%.3f Mpps/worker), worker %.0f cyc/pkt, avg frame %.0f B, "
            "RSS %.0f MB (peak %.0f MB)\n",
            rr->m_mpps, rr->m_mpps / nw, rr->m_cyc_work, rr->avg_wire, rr->rss_mb, rr->hwm_mb);
    fflush(OUT);
    check_rss(label);
    return 0;
}

/* ---------------- 微基准（热缓存，单线程） ---------------- */

struct micro_res {
    double parse, exact, acl[DF_ACL_NK], kw, kw_bytes, host, url_hit, url_www, sni, memcpy_;
    double pf_var, pf_fix, pf_rate;    /* 内置引擎第一级过滤的复现：现写法 / 定长读取，每字节周期；通过率 */
    double pf_big, pf_big_rate;        /* 过滤器扩大到 2^20 位时的每字节周期和通过率 */
    double acl_pkts[DF_ACL_NK];
    unsigned anch[6];            /* 关键字锚点长度 0(无)..4 */
    unsigned url_anchor_max, kw_anchor_max;
    char     url_anchor_key[8];
};
static struct micro_res MR;
static int MR_done;

static int cmp_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}

/* 与内置引擎相同的锚点选取：最长的连续全掩码字节段（最多 4 字节） */
static unsigned anchor_of(const uint8_t *mask, unsigned len, unsigned *off)
{
    unsigned best = 0, run = 0;

    *off = 0;
    for (unsigned j = 0; j < len; j++) {
        run = mask[j] == 0xff ? run + 1 : 0;
        if (run > best && best < 4) {
            best = run > 4 ? 4 : run;
            *off = j + 1 - best;
        }
    }
    return best;
}

static unsigned max_dup(uint32_t *keys, unsigned n)
{
    unsigned best = 0, run = 0;

    qsort(keys, n, sizeof(uint32_t), cmp_u32);
    for (unsigned i = 0; i < n; i++) {
        run = i && keys[i] == keys[i - 1] ? run + 1 : 1;
        best = run > best ? run : best;
    }
    return best;
}

static void anchor_stats(void)
{
    uint32_t nkw = G.n[C_KW] * G.users, nu = G.n[C_URL] * G.users, a4 = 0, ua = 0;
    uint32_t *k4 = malloc(sizeof(uint32_t) * (nkw + 1)), *uk = malloc(sizeof(uint32_t) * (nu + 1));
    uint32_t ukey_max = 0;

    if (k4 == NULL || uk == NULL) {
        free(k4);
        free(uk);
        return;
    }
    for (unsigned u = 0; u < G.users; u++) {
        for (uint32_t i = 0; i < G.n[C_KW]; i++) {
            struct df_kw_spec k;
            unsigned off, l;
            gen_kw(u, i, &k);
            l = anchor_of(k.mask, k.len, &off);
            MR.anch[l]++;
            if (l == 4)
                memcpy(&k4[a4++], k.value + off, 4);
        }
        for (uint32_t i = 0; i < G.n[C_URL]; i++) {
            char p[DF_INFO_MAX_LEN + 1];
            uint8_t match;
            unsigned n = gen_url(u, i, p, sizeof(p), &match);
            if (match != DF_IM_EXACT && n >= 4)
                memcpy(&uk[ua++], p, 4);     /* URL 模式全掩码：锚点是前 4 字节 */
        }
    }
    MR.kw_anchor_max = max_dup(k4, a4);
    MR.url_anchor_max = max_dup(uk, ua);
    for (unsigned i = 0, run = 0; i < ua; i++) {
        run = i && uk[i] == uk[i - 1] ? run + 1 : 1;
        if (run == MR.url_anchor_max && run > ukey_max) {
            ukey_max = run;
            memcpy(MR.url_anchor_key, &uk[i], 4);
            MR.url_anchor_key[4] = '\0';
        }
    }
    free(k4);
    free(uk);
}

/*
 * 复现 df_kw.c ref_scan 的第一级过滤（锚点 -> 65536 位过滤器），比较两种取 key 的写法：
 * 现写法 memcpy(&k, p, l + 1)（长度可变，编译成逐字节拷贝到栈上再整读，存储转发失败），
 * 改进写法：一次读 4 字节再按锚点长度截取。has 为存在的锚点长度位图。
 */
static __attribute__((noinline)) uint64_t pf_var(const uint8_t *d, uint32_t len, unsigned has,
                                                 const uint64_t (*filt)[1024])
{
    uint64_t hits = 0;

    for (uint32_t j = 0; j < len; j++)
        for (unsigned l = 0; l < 4; l++) {
            uint32_t k = 0, f;
            if (!(has & (1u << l)) || j + l + 1 > len)
                continue;
            memcpy(&k, d + j, l + 1);
            f = (k * 0x85EBCA6Bu) >> 16;
            hits += (filt[l][f >> 6] >> (f & 63)) & 1;
        }
    return hits;
}

static __attribute__((noinline)) uint64_t pf_fix(const uint8_t *d, uint32_t len, unsigned has,
                                                 const uint64_t (*filt)[1024])
{
    static const uint32_t km[4] = {0xffu, 0xffffu, 0xffffffu, 0xffffffffu};
    uint64_t hits = 0;

    for (uint32_t j = 0; j + 4 <= len; j++) {
        uint32_t w4;
        memcpy(&w4, d + j, 4);
        for (unsigned l = 0; l < 4; l++) {
            uint32_t f;
            if (!(has & (1u << l)))
                continue;
            f = ((w4 & km[l]) * 0x85EBCA6Bu) >> 16;
            hits += (filt[l][f >> 6] >> (f & 63)) & 1;
        }
    }
    return hits;
}

/* 同上，过滤器 2^20 位（每种锚点长度 128KB，放在 L2） */
#define PF_BIG_WORDS (1u << 14)
static __attribute__((noinline)) uint64_t pf_big(const uint8_t *d, uint32_t len, unsigned has,
                                                 const uint64_t (*filt)[PF_BIG_WORDS])
{
    static const uint32_t km[4] = {0xffu, 0xffffu, 0xffffffu, 0xffffffffu};
    uint64_t hits = 0;

    for (uint32_t j = 0; j + 4 <= len; j++) {
        uint32_t w4;
        memcpy(&w4, d + j, 4);
        for (unsigned l = 0; l < 4; l++) {
            uint32_t f;
            if (!(has & (1u << l)))
                continue;
            f = ((w4 & km[l]) * 0x85EBCA6Bu) >> 12;
            hits += (filt[l][f >> 6] >> (f & 63)) & 1;
        }
    }
    return hits;
}

static int count_hit(uint32_t id, const void *op, void *ctx)
{
    (void)id;
    (void)op;
    (*(uint64_t *)ctx)++;
    return 0;
}

static void count_info(uint32_t ridx, void *ctx)
{
    (void)ridx;
    (*(uint64_t *)ctx)++;
}

#define MS_N 8192

static void run_micro(void)
{
    static uint8_t pk[MS_N][TMPL_MAX];
    static uint16_t plen[MS_N];
    static struct df_pkt_meta pm[MS_N];
    static uint8_t dst[TMPL_MAX];
    const struct df_rt *rt = SH.rt;
    struct rng r = {G.seed ^ 0x31c90u};
    uint64_t t0, sink = 0, payb = 0;
    const unsigned rep = 8;
    static char names[1024][300];
    static uint16_t nlen[1024];

    anchor_stats();
    for (unsigned k = 0; k < MS_N; k++) {
        struct flow f;
        unsigned kind = rndn(&r, 1000) < (unsigned)(G.kw_w[K_SMALL] * 1000) ? K_SMALL
                      : rndn(&r, 1000) < 312 ? K_MID : K_BIG;
        const struct tmpl *t;
        gen_flow(mix64(k + 0x1234567ull), &f);
        if (f.kwt && kind != K_SMALL)
            t = KWT[f.kwt - 1].t[kind - K_MID];
        else
            t = TG[shape_id(f.encap, f.v6, f.proto)][kind][k % NVAR];
        memcpy(pk[k], t->d, t->len);
        patch(pk[k], t->ip_off, t->l4_off, t->family, &f, rndn(&r, 2));
        plen[k] = t->len;
    }
    /* memcpy（热缓存） */
    t0 = rte_rdtsc();
    for (unsigned it = 0; it < rep; it++)
        for (unsigned k = 0; k < MS_N; k++) {
            rte_memcpy(dst, pk[k], plen[k]);
            sink += dst[k % 64];
        }
    MR.memcpy_ = (double)(rte_rdtsc() - t0) / (rep * MS_N);
    /* 解析 */
    t0 = rte_rdtsc();
    for (unsigned it = 0; it < rep; it++)
        for (unsigned k = 0; k < MS_N; k++)
            sink += (uint64_t)df_parse(pk[k], plen[k], &SH.pcfg, &pm[k]);
    MR.parse = (double)(rte_rdtsc() - t0) / (rep * MS_N);
    /* 精确五元组：每批 32 */
    t0 = rte_rdtsc();
    for (unsigned it = 0; it < rep; it++)
        for (unsigned k = 0; k + BURST <= MS_N; k += BURST) {
            const struct df_key5 *keys[BURST];
            const struct df_xslot *xs[BURST];
            for (unsigned i = 0; i < BURST; i++)
                keys[i] = df_match_key(&pm[k + i], 1);
            df_exact_lookup(SH.exact, keys, BURST, xs);
            sink += xs[0] != NULL;
        }
    MR.exact = (double)(rte_rdtsc() - t0) / (rep * MS_N);
    /* ACL：用户 0 的各上下文，只送对应地址族的报文 */
    for (unsigned kind = 0; kind < DF_ACL_NK; kind++) {
        const struct df_acl_set *set = rt ? rt->acl[0][kind] : NULL;
        uint8_t want = kind == DF_ACL_N4 || kind == DF_ACL_W4 ? DF_AF_V4
                     : kind == DF_ACL_L2 ? DF_AF_NONE : DF_AF_V6;
        uint64_t n = 0, cyc = 0;
        if (set == NULL)
            continue;
        for (unsigned it = 0; it < rep; it++) {
            uint8_t in[BURST][DF_ACL_INBUF];
            const uint8_t *dp[BURST];
            uint32_t res[BURST];
            unsigned m = 0;
            for (unsigned k = 0; k <= MS_N; k++) {
                if (k < MS_N) {
                    if (df_match_key(&pm[k], 1)->family != want)
                        continue;
                    df_acl_fill(kind, &pm[k], 1, pk[k], in[m]);
                    dp[m] = in[m];
                    m++;
                }
                if (m == BURST || (k == MS_N && m > 0)) {
                    uint64_t a = rte_rdtsc();
                    df_acl_classify(set, dp, res, m, SH.u[0].meta);
                    cyc += rte_rdtsc() - a;
                    n += m;
                    sink += res[0];
                    m = 0;
                }
            }
        }
        MR.acl[kind] = n ? (double)cyc / (double)n : 0;
        MR.acl_pkts[kind] = (double)n / rep;
    }
    /* 关键字：与 worker 相同的扫描区间（匹配层取内层） */
    if (rt && rt->kw) {
        uint8_t bufs = df_kw_bufs(rt->kw);
        t0 = rte_rdtsc();
        for (unsigned it = 0; it < rep; it++)
            for (unsigned k = 0; k < MS_N; k++) {
                const struct df_pkt_meta *m = &pm[k];
                uint16_t poff, pl;
                uint32_t l3end = m->inner_l3_end ? m->inner_l3_end : plen[k];
                df_match_payload(m, 1, &poff, &pl);
                if (it == 0)
                    payb += pl;
                for (unsigned b = 0; b < DF_KW_NBUF; b++) {
                    uint32_t s, e = l3end;
                    if (!(bufs & (1u << b)))
                        continue;
                    if (b == DF_KB_L2) {
                        s = 0;
                        if (m->outer_l3 != DF_IDX_NONE && m->outer_l3_end <= plen[k])
                            e = m->outer_l3_end;
                    } else if (b == DF_KB_L3) {
                        s = df_match_l3_off(m, 1);
                    } else if (b == DF_KB_L4) {
                        s = df_match_l4_off(m, 1);
                    } else {
                        s = poff;
                        e = (uint32_t)poff + pl;
                    }
                    if (s >= e || e > plen[k])
                        continue;
                    df_kw_scan(rt->kw, 0, b, pk[k] + s, e - s, count_hit, &sink);
                }
            }
        MR.kw = (double)(rte_rdtsc() - t0) / (rep * MS_N);
        MR.kw_bytes = (double)payb / MS_N;
    }
    /* HOST / SNI / URL：一半命中规则、一半不命中 */
    if (rt && rt->info) {
        for (unsigned k = 0; k < 1024; k++) {
            uint8_t match;
            if (k & 1) {
                nlen[k] = (uint16_t)gen_name(C_HOST, 0, rndn(&r, G.n[C_HOST] ? G.n[C_HOST] : 1), names[k],
                                             sizeof(names[k]), &match);
            } else {
                int n = snprintf(names[k], sizeof(names[k]), "www.n%x.miss-%x.org", rndn(&r, 1u << 24), k);
                nlen[k] = (uint16_t)(n > 0 ? n : 0);
            }
        }
        t0 = rte_rdtsc();
        for (unsigned it = 0; it < 64; it++)
            for (unsigned k = 0; k < 1024; k++)
                df_info_match_name(rt->info, DF_IK_HOST, names[k], nlen[k], count_info, &sink);
        MR.host = (double)(rte_rdtsc() - t0) / (64 * 1024);
        t0 = rte_rdtsc();
        for (unsigned it = 0; it < 64; it++)
            for (unsigned k = 0; k < 1024; k++)
                df_info_match_name(rt->info, DF_IK_SNI, names[k], nlen[k], count_info, &sink);
        MR.sni = (double)(rte_rdtsc() - t0) / (64 * 1024);
        /* URL：以 www./api. 等常见前缀开头（真实流量的典型情况） */
        for (unsigned k = 0; k < 1024; k++) {
            int n = snprintf(names[k], sizeof(names[k]), "%s.n%x.example.com/a/b/%x.html", NPRE[k % 8],
                             rndn(&r, 1u << 24), k);
            nlen[k] = (uint16_t)(n > 0 ? n : 0);
        }
        t0 = rte_rdtsc();
        for (unsigned it = 0; it < 4; it++)
            for (unsigned k = 0; k < 1024; k++)
                df_info_match_url(rt->info, 0, names[k], nlen[k], count_info, &sink);
        MR.url_www = (double)(rte_rdtsc() - t0) / (4 * 1024);
        for (unsigned k = 0; k < 1024; k++) {
            uint8_t match;
            int n = snprintf(names[k], sizeof(names[k]), "q%x.example.net/z/%x", rndn(&r, 1u << 24), k);
            (void)match;
            nlen[k] = (uint16_t)(n > 0 ? n : 0);
        }
        t0 = rte_rdtsc();
        for (unsigned it = 0; it < 4; it++)
            for (unsigned k = 0; k < 1024; k++)
                df_info_match_url(rt->info, 0, names[k], nlen[k], count_info, &sink);
        MR.url_hit = (double)(rte_rdtsc() - t0) / (4 * 1024);
    }
    /* 第一级过滤复现：用全部关键字规则和组合原子的锚点建过滤器，扫各报文的载荷 */
    {
        static uint64_t filt[4][1024], big[4][PF_BIG_WORDS];
        unsigned has = 0;
        uint64_t pos = 0, pass = 0, pass_big = 0, c_var = 0, c_fix = 0, c_big = 0;

        memset(filt, 0, sizeof(filt));
        memset(big, 0, sizeof(big));
        for (unsigned u = 0; u < G.users; u++)
            for (uint32_t i = 0; i < G.n[C_KW] + G.n[C_COMBO]; i++) {
                struct df_kw_spec k;
                unsigned off, l;
                uint32_t key = 0, f;
                if (i < G.n[C_KW])
                    gen_kw(u, i, &k);
                else
                    combo_kw(u, i - G.n[C_KW], &k);
                l = anchor_of(k.mask, k.len, &off);
                if (l == 0)
                    continue;
                memcpy(&key, k.value + off, l);
                f = (key * 0x85EBCA6Bu) >> 16;
                filt[l - 1][f >> 6] |= 1ull << (f & 63);
                f = (key * 0x85EBCA6Bu) >> 12;
                big[l - 1][f >> 6] |= 1ull << (f & 63);
                has |= 1u << (l - 1);
            }
        for (unsigned it = 0; it < 4; it++)
            for (unsigned k = 0; k < MS_N; k++) {
                uint16_t poff, pl;
                uint64_t a, b, c, h1, h2, h3;
                df_match_payload(&pm[k], 1, &poff, &pl);
                if (pl == 0 || (uint32_t)poff + pl > plen[k])
                    continue;
                a = rte_rdtsc();
                h1 = pf_var(pk[k] + poff, pl, has, (const uint64_t (*)[1024])filt);
                b = rte_rdtsc();
                h2 = pf_fix(pk[k] + poff, pl, has, (const uint64_t (*)[1024])filt);
                c = rte_rdtsc();
                h3 = pf_big(pk[k] + poff, pl, has, (const uint64_t (*)[PF_BIG_WORDS])big);
                c_var += b - a;
                c_fix += c - b;
                c_big += rte_rdtsc() - c;
                if (it == 0) {
                    pos += pl;
                    pass += h1;
                    pass_big += h3;
                }
                sink += h1 ^ h2 ^ h3;
            }
        MR.pf_var = pos ? (double)c_var / (4.0 * (double)pos) : 0;
        MR.pf_fix = pos ? (double)c_fix / (4.0 * (double)pos) : 0;
        MR.pf_rate = pos ? (double)pass / (double)pos : 0;
        MR.pf_big = pos ? (double)c_big / (4.0 * (double)pos) : 0;
        MR.pf_big_rate = pos ? (double)pass_big / (double)pos : 0;
    }
    MR_done = 1;
    fprintf(OUT, "\n== micro-benchmarks (hot cache, lcore %u, %u sample packets; sink %" PRIu64 ") ==\n",
            rte_lcore_id(), MS_N, sink & 1);
    fprintf(OUT, "  memcpy %.0f  df_parse %.0f  df_exact_lookup %.0f cyc/pkt\n", MR.memcpy_, MR.parse, MR.exact);
    for (unsigned kind = 0; kind < DF_ACL_NK; kind++)
        if (MR.acl[kind] > 0)
            fprintf(OUT, "  df_acl_classify user0 kind %u (%u ctx, %u rules): %.0f cyc/pkt\n", kind,
                    rt->acl[0][kind]->n, rt->acl[0][kind]->nrules, MR.acl[kind]);
    if (MR.kw > 0)
        fprintf(OUT, "  df_kw_scan (%s, %u patterns): %.0f cyc/pkt, payload avg %.0f B -> %.1f cyc/payload byte\n",
                df_kw_engine_name(rt->kw), df_kw_count(rt->kw), MR.kw, MR.kw_bytes,
                MR.kw_bytes > 0 ? MR.kw / MR.kw_bytes : 0);
    fprintf(OUT, "  keyword anchors (len 0..4): %u %u %u %u %u; largest 4-byte anchor bucket %u\n", MR.anch[0],
            MR.anch[1], MR.anch[2], MR.anch[3], MR.anch[4], MR.kw_anchor_max);
    fprintf(OUT, "  ref_scan 1st-stage filter replica: current memcpy(len=l+1) %.1f cyc/byte, fixed 4-byte load "
            "%.1f cyc/byte; filter pass rate %.2f%% of positions\n", MR.pf_var, MR.pf_fix, MR.pf_rate * 100);
    fprintf(OUT, "  same with a 2^20-bit filter: %.1f cyc/byte, pass rate %.2f%%\n", MR.pf_big, MR.pf_big_rate * 100);
    if (MR.host > 0)
        fprintf(OUT, "  df_info_match_name host %.0f / sni %.0f cyc; df_info_match_url 'www.' URL %.0f cyc, "
                "other URL %.0f cyc; URL prefix/substr anchor '%s' shared by %u patterns\n",
                MR.host, MR.sni, MR.url_www, MR.url_hit, MR.url_anchor_key, MR.url_anchor_max);
    fflush(OUT);
}

/* ---------------- 输出 ---------------- */

static double cores_needed(double mpps_per_core)
{
    return mpps_per_core > 0 ? 30.5 / mpps_per_core : 0;
}

static void print_summary(void)
{
    fprintf(OUT, "\n== rule load (all users) ==\n%-8s %10s %8s %11s %12s %10s %10s %10s\n", "class", "rules",
            "dups", "add ms", "commit ms", "RSS MB", "peak MB", "heap MB");
    for (unsigned c = 0; c < C_N; c++)
        if (LOADS[c].done)
            fprintf(OUT, "%-8s %10" PRIu64 " %8" PRIu64 " %11.1f %12.1f %10.0f %10.0f %10.0f\n", CLS_NAME[c],
                    LOADS[c].rules, LOADS[c].dups, LOADS[c].load_us / 1000.0, LOADS[c].commit_us / 1000.0,
                    LOADS[c].rss_mb, LOADS[c].hwm_mb, LOADS[c].heap_mb);
    fprintf(OUT, "\n== summary (TSC %.3f GHz; cycles are TSC cycles; medians of %u windows) ==\n",
            (double)G.hz / 1e9, G.repeat);
    fprintf(OUT, "%-26s %3s %9s %8s %7s %7s %8s %8s %9s %7s %7s\n", "run", "wk", "flows/wk", "Mpps",
            "Mpps/wk", "cyc/pkt", "alloc", "memcpy", "worker", "net/wk", "cores");
    for (unsigned i = 0; i < NRUNS; i++) {
        const struct run_res *r = &RUNS[i];
        double net = r->m_cyc_work > 0 ? (double)G.hz / r->m_cyc_work / 1e6 : 0;
        fprintf(OUT, "%-26s %3u %9u %8.3f %7.3f %7.0f %8.0f %8.0f %9.0f %7.3f %7.1f\n", r->label, r->nw,
                r->flows_per_worker, r->m_mpps, r->m_mpps / r->nw, r->m_cyc_total, r->m_cyc_alloc,
                r->m_cyc_copy, r->m_cyc_work, net, cores_needed(net));
    }
    fprintf(OUT, "  Mpps/wk: measured incl. mbuf alloc + memcpy; net/wk = TSC / worker cycles "
            "(alloc and memcpy removed); cores = 30.5 / net/wk\n");
    for (unsigned i = 0; i < NRUNS; i++) {
        const struct run_res *r = &RUNS[i];
        const struct df_wstats *s = &r->st;
        fprintf(OUT, "  [%s] rx %" PRIu64 " tx %" PRIu64 " nomatch %" PRIu64 " drop_rule %" PRIu64
                " drop_firstn %" PRIu64 " drop_nopayload %" PRIu64 " drop_action %" PRIu64 " copies %" PRIu64
                " anomaly %" PRIu64 " kw_scans %" PRIu64 " kw_hits %" PRIu64 " dyn_binds %" PRIu64
                " info_found %" PRIu64 " flows_new %" PRIu64 " flows_full %" PRIu64 " flows %" PRIu64 "\n",
                r->label, s->rx_pkts, s->tx_pkts, s->nomatch, s->drop_rule, s->drop_firstn, s->drop_nopayload,
                s->drop_action, s->copies, s->anomaly, s->kw_scans, s->kw_hits, s->dyn_binds, s->info_found,
                s->flows_new, s->flows_full, r->flows);
        fprintf(OUT, "  [%s] rule hits by type (whole run incl. warmup):", r->label);
        for (unsigned t = DF_RT_EXACT; t < DF_RT_NTYPES; t++)
            fprintf(OUT, " %s %" PRIu64, RT_NAME[t], r->hits[t]);
        fprintf(OUT, "\n");
    }
    if (G.stages && NRUNS >= 2) {
        const double total = RUNS[NRUNS - 1].m_cyc_work;
        fprintf(OUT, "\n  incremental worker cycles per packet (stages):\n");
        for (unsigned i = 0; i < NRUNS; i++) {
            double inc = i ? RUNS[i].m_cyc_work - RUNS[i - 1].m_cyc_work : RUNS[i].m_cyc_work;
            fprintf(OUT, "    %-26s %7.0f cyc  +%7.0f  (%5.1f%% of full)\n", RUNS[i].label, RUNS[i].m_cyc_work,
                    inc, total > 0 ? inc * 100 / total : 0);
        }
    }
    if (G.scaling && NRUNS >= 2 && RUNS[0].nw == 1) {
        fprintf(OUT, "\n  scaling (vs 1 worker):\n");
        for (unsigned i = 0; i < NRUNS; i++)
            fprintf(OUT, "    %u worker(s): %.3f Mpps total, ratio %.2f, efficiency %.0f%%\n", RUNS[i].nw,
                    RUNS[i].m_mpps, RUNS[i].m_mpps / RUNS[0].m_mpps,
                    RUNS[i].m_mpps / RUNS[0].m_mpps / RUNS[i].nw * 100);
    }
}

static void json_out(void)
{
    struct df_jw w;
    uint64_t rss, hwm;

    mem_read(&rss, &hwm);
    df_jw_init(&w);
    df_jw_obj(&w);
    df_jw_key(&w, "config");
    df_jw_obj(&w);
    df_jw_kuint(&w, "users", G.users);
    df_jw_key(&w, "scale");
    {
        char b[32];
        snprintf(b, sizeof(b), "%g", G.scale);
        df_jw_raw(&w, b, strlen(b));
    }
    df_jw_kuint(&w, "flows", G.flows);
    df_jw_kbool(&w, "flows_per_worker", G.per_worker);
    df_jw_kuint(&w, "pkt_size", G.pkt_size);
    df_jw_kuint(&w, "repeat", G.repeat);
    df_jw_kstr(&w, "kw_bases", G.kw_mixed ? "mixed" : "payload");
    df_jw_kuint(&w, "tsc_hz", G.hz);
    df_jw_kstr(&w, "kw_engine", SH.rt && SH.rt->kw ? df_kw_engine_name(SH.rt->kw) : "none");
    df_jw_key(&w, "rules_per_user");
    df_jw_obj(&w);
    for (unsigned c = 0; c < C_N; c++)
        df_jw_kuint(&w, CLS_NAME[c], G.n[c]);
    df_jw_obj_end(&w);
    df_jw_obj_end(&w);

    df_jw_key(&w, "load");
    df_jw_arr(&w);
    for (unsigned c = 0; c < C_N; c++) {
        if (!LOADS[c].done)
            continue;
        df_jw_obj(&w);
        df_jw_kstr(&w, "class", CLS_NAME[c]);
        df_jw_kuint(&w, "rules", LOADS[c].rules);
        df_jw_kuint(&w, "dups", LOADS[c].dups);
        df_jw_kuint(&w, "add_us", LOADS[c].load_us);
        df_jw_kuint(&w, "commit_us", LOADS[c].commit_us);
        df_jw_kuint(&w, "rss_mb", (uint64_t)LOADS[c].rss_mb);
        df_jw_kuint(&w, "peak_rss_mb", (uint64_t)LOADS[c].hwm_mb);
        df_jw_kuint(&w, "dpdk_heap_mb", (uint64_t)LOADS[c].heap_mb);
        df_jw_obj_end(&w);
    }
    df_jw_arr_end(&w);

    df_jw_key(&w, "runs");
    df_jw_arr(&w);
    for (unsigned i = 0; i < NRUNS; i++) {
        const struct run_res *r = &RUNS[i];
        char b[64];
#define JD(k, v) do { df_jw_key(&w, k); snprintf(b, sizeof(b), "%.3f", (double)(v)); df_jw_raw(&w, b, strlen(b)); } while (0)
        df_jw_obj(&w);
        df_jw_kstr(&w, "label", r->label);
        df_jw_kuint(&w, "workers", r->nw);
        df_jw_kuint(&w, "flows_per_worker", r->flows_per_worker);
        JD("mpps_total", r->m_mpps);
        JD("gbps_total", r->m_gbps);
        JD("cyc_total", r->m_cyc_total);
        JD("cyc_alloc", r->m_cyc_alloc);
        JD("cyc_memcpy", r->m_cyc_copy);
        JD("cyc_worker", r->m_cyc_work);
        JD("mpps_per_worker_net", r->m_cyc_work > 0 ? (double)G.hz / r->m_cyc_work / 1e6 : 0);
        JD("cores_for_30_5mpps", cores_needed(r->m_cyc_work > 0 ? (double)G.hz / r->m_cyc_work / 1e6 : 0));
        JD("avg_frame_bytes", r->avg_wire);
        JD("mpps_min", vmin(r->mpps_total, r->nwin));
        JD("mpps_max", vmax(r->mpps_total, r->nwin));
        JD("warm_newflow_cyc", r->warm_cyc[0]);
        JD("warm_second_cyc", r->warm_cyc[1]);
        JD("warm_firstdata_cyc", r->warm_cyc[2]);
        df_jw_kuint(&w, "flows", r->flows);
        df_jw_kuint(&w, "rss_mb", (uint64_t)r->rss_mb);
        df_jw_key(&w, "windows");
        df_jw_arr(&w);
        for (unsigned k = 0; k < r->nwin; k++) {
            df_jw_obj(&w);
            JD("mpps", r->mpps_total[k]);
            JD("cyc_worker", r->cyc_work[k]);
            JD("cyc_total", r->cyc_total[k]);
            df_jw_obj_end(&w);
        }
        df_jw_arr_end(&w);
        df_jw_key(&w, "stats");
        df_jw_obj(&w);
        df_jw_kuint(&w, "rx_pkts", r->st.rx_pkts);
        df_jw_kuint(&w, "tx_pkts", r->st.tx_pkts);
        df_jw_kuint(&w, "nomatch", r->st.nomatch);
        df_jw_kuint(&w, "drop_rule", r->st.drop_rule);
        df_jw_kuint(&w, "drop_action", r->st.drop_action);
        df_jw_kuint(&w, "copies", r->st.copies);
        df_jw_kuint(&w, "anomaly", r->st.anomaly);
        df_jw_kuint(&w, "kw_scans", r->st.kw_scans);
        df_jw_kuint(&w, "kw_hits", r->st.kw_hits);
        df_jw_kuint(&w, "dyn_binds", r->st.dyn_binds);
        df_jw_kuint(&w, "info_found", r->st.info_found);
        df_jw_kuint(&w, "flows_new", r->st.flows_new);
        df_jw_obj_end(&w);
        df_jw_key(&w, "rule_hits");
        df_jw_obj(&w);
        for (unsigned t = DF_RT_EXACT; t < DF_RT_NTYPES; t++)
            df_jw_kuint(&w, RT_NAME[t], r->hits[t]);
        df_jw_obj_end(&w);
        df_jw_obj_end(&w);
    }
    df_jw_arr_end(&w);
    if (MR_done) {
        char b[64];
        df_jw_key(&w, "micro");
        df_jw_obj(&w);
        JD("memcpy", MR.memcpy_);
        JD("df_parse", MR.parse);
        JD("df_exact_lookup", MR.exact);
        for (unsigned k = 0; k < DF_ACL_NK; k++) {
            char kn[32];
            snprintf(kn, sizeof(kn), "df_acl_classify_kind%u", k);
            JD(kn, MR.acl[k]);
        }
        JD("df_kw_scan", MR.kw);
        JD("kw_filter_replica_current_cyc_per_byte", MR.pf_var);
        JD("kw_filter_replica_fixed_load_cyc_per_byte", MR.pf_fix);
        JD("kw_filter_pass_rate", MR.pf_rate);
        JD("kw_filter_big_cyc_per_byte", MR.pf_big);
        JD("kw_filter_big_pass_rate", MR.pf_big_rate);
        JD("kw_payload_bytes", MR.kw_bytes);
        JD("df_info_match_host", MR.host);
        JD("df_info_match_sni", MR.sni);
        JD("df_info_match_url_www", MR.url_www);
        JD("df_info_match_url_other", MR.url_hit);
        df_jw_kuint(&w, "url_anchor_max_bucket", MR.url_anchor_max);
        df_jw_kuint(&w, "kw_anchor_max_bucket", MR.kw_anchor_max);
        df_jw_obj_end(&w);
#undef JD
    }
    if (AL.done) {
        char b[64];
        df_jw_key(&w, "mask_acl");
        df_jw_obj(&w);
        df_jw_kuint(&w, "chunk", G.acl_chunk ? G.acl_chunk : DF_ACL_CHUNK_AUTO);
        df_jw_kbool(&w, "split", G.acl_split_ns != UINT64_MAX);
        for (unsigned k = 0; k < DF_ACL_NK; k++) {
            char kn[32];
            snprintf(kn, sizeof(kn), "chunks_%s", ACL_KIND[k]);
            df_jw_kuint(&w, kn, AL.chunks[k]);
        }
        df_jw_kuint(&w, "commit_chunk_builds", AL.st.jobs);
        df_jw_kuint(&w, "commit_threads", AL.st.threads);
#define JD2(k, v) do { df_jw_key(&w, k); snprintf(b, sizeof(b), "%.3f", (double)(v)); df_jw_raw(&w, b, strlen(b)); } while (0)
        JD2("commit_cpu_ms", AL.st.cpu_ns_sum / 1e6);
        if (PR.done) {
            df_jw_kuint(&w, "prio_single_n", PR.n);
            JD2("prio_single_median_ms", PR.med_ms);
            JD2("prio_single_p90_ms", PR.p90_ms);
            JD2("prio_single_max_ms", PR.max_ms);
            JD2("prio_single_chunks_avg", PR.avg_chunks);
            df_jw_kuint(&w, "prio_batch_n", PR.batch);
            JD2("prio_batch_ms", PR.batch_ms);
            df_jw_kuint(&w, "prio_batch_chunks", PR.batch_chunks);
            df_jw_kuint(&w, "prio_batch_threads", PR.batch_threads);
            JD2("commit_add1_ms", PR.inc_add_ms[0]);
            JD2("commit_del1_ms", PR.inc_del_ms[0]);
            JD2("commit_add1000_ms", PR.inc_add_ms[1]);
            JD2("commit_del1000_ms", PR.inc_del_ms[1]);
        }
#undef JD2
        df_jw_obj_end(&w);
    }
    df_jw_kstr(&w, "loadavg_start", LOAD0);
    df_jw_kstr(&w, "loadavg_end", LOAD1);
    df_jw_kuint(&w, "final_rss_mb", rss / 1024);
    df_jw_kuint(&w, "peak_rss_mb", hwm / 1024);
    df_jw_obj_end(&w);
    if (w.buf)
        printf("%s\n", w.buf);
    df_jw_free(&w);
}

/* ---------------- 参数 ---------------- */

static void usage(void)
{
    fputs("usage: dfbench [options]\n"
          "  --users N          users 1..4 (default 1)\n"
          "  --scale F          rule scale, 1.0 = full spec per user (default 1.0)\n"
          "  --flows N          concurrent flows (default 1000000)\n"
          "  --flows-per-worker every worker gets N flows (default: N split across workers like RSS)\n"
          "  --pkt-size B       average frame size incl. FCS, 64/576/1500 mix (default 800)\n"
          "  --seconds S        measurement window (default 5)\n"
          "  --repeat R         windows per run, median reported (default 3, max 16)\n"
          "  --lcores LIST      worker lcores, e.g. 1 or 0-3 (default 1)\n"
          "  --main-lcore N     main lcore (default: lowest CPU not in --lcores)\n"
          "  --scaling          run with the first 1..N lcores of --lcores\n"
          "  --stages           add rule classes one by one and measure each stage\n"
          "  --engine E         keyword engine auto|builtin|hyperscan (default auto)\n"
          "  --skip-rules LIST  rule classes not to load: exact4,exact6,exact,mask,keyword,host,url,sni,info,combo\n"
          "  --kw-bases B       payload (default, per design: most keywords are payload-based) or\n"
          "                     mixed (85% payload, 5% each L2/L3/L4 base)\n"
          "  --hit-ratio SPEC   F (scale default mix to F) or exact=,mask=,kw=,host=,url=,sni=,combo=\n"
          "  --micro            per-function micro-benchmarks after the runs\n"
          "  --json             machine-readable result on stdout (text goes to stderr)\n"
          "  --mem MB           EAL memory (-m), default estimated from scale and flows\n"
          "  --max-rss MB       abort when peak RSS exceeds this (default 12000)\n"
          "  --seed N           generator seed\n"
          "  --kw-max-pkts N    keyword-scan only the first N packets of each flow (0 = all)\n"
          "  --kw-max-bytes N   keyword-scan at most N bytes per packet (0 = all)\n"
          "  --acl-chunk N      mask-rule ACL chunk size for N4/N6 (rules per chunk, 0 = auto)\n"
          "  --acl-threads N    ACL compile threads (0 = auto: min(4, spare CPUs + 1))\n"
          "  --acl-split-ms MS  split chunks whose compile takes longer (0 = never; default 300,\n"
          "                     W4/W6/L2 twice that)\n"
          "  --prio-test N      after loading: change the priority of N random mask rules of user 0\n"
          "                     one by one (median/max time), then one batch (see --prio-batch)\n"
          "  --prio-batch B     batch size for --prio-test (default N)\n",
          stderr);
}

static int parse_lcores(const char *s, unsigned *out, unsigned max)
{
    unsigned n = 0;

    while (*s) {
        char *e;
        unsigned long a = strtoul(s, &e, 10), b;
        if (e == s)
            return -1;
        b = a;
        if (*e == '-') {
            s = e + 1;
            b = strtoul(s, &e, 10);
            if (e == s || b < a)
                return -1;
        }
        for (unsigned long x = a; x <= b; x++) {
            if (n >= max || x >= RTE_MAX_LCORE)
                return -1;
            for (unsigned i = 0; i < n; i++)
                if (out[i] == x)
                    return -1;
            out[n++] = (unsigned)x;
        }
        s = e;
        if (*s == ',')
            s++;
        else if (*s)
            return -1;
    }
    return (int)n;
}

static int parse_hit(const char *s)
{
    char *e;
    double f = strtod(s, &e), tot = 0;

    if (*e == '\0') {
        double def = 0;
        if (f < 0 || f > 1)
            return -1;
        for (unsigned c = 0; c < H_N; c++)
            def += HIT_DEF[c];
        for (unsigned c = 0; c < H_N; c++)
            G.hit[c] = HIT_DEF[c] * f / def;
        return 0;
    }
    memset(G.hit, 0, sizeof(G.hit));
    while (*s) {
        const char *eq = strchr(s, '=');
        unsigned c;
        if (eq == NULL)
            return -1;
        for (c = 0; c < H_N; c++)
            if (strlen(HIT_NAME[c]) == (size_t)(eq - s) && strncmp(s, HIT_NAME[c], (size_t)(eq - s)) == 0)
                break;
        if (c == H_N && (size_t)(eq - s) == 7 && strncmp(s, "keyword", 7) == 0)
            c = H_KW;
        if (c == H_N)
            return -1;
        G.hit[c] = strtod(eq + 1, &e);
        if (e == eq + 1 || G.hit[c] < 0)
            return -1;
        s = *e == ',' ? e + 1 : e;
        if (*e && *e != ',')
            return -1;
    }
    for (unsigned c = 0; c < H_N; c++)
        tot += G.hit[c];
    return tot <= 1.0 + 1e-9 ? 0 : -1;
}

/* "keyword,combo"：类别名，exact = exact4+exact6，info = host+url+sni */
static int parse_skip(const char *s)
{
    char buf[256], *save = NULL;

    if (strlen(s) >= sizeof(buf))
        return -1;
    strcpy(buf, s);
    for (char *t = strtok_r(buf, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
        unsigned c, found = 0;
        if (strcmp(t, "exact") == 0) {
            G.skip |= (1u << C_EX4) | (1u << C_EX6);
            continue;
        }
        if (strcmp(t, "info") == 0) {
            G.skip |= (1u << C_HOST) | (1u << C_URL) | (1u << C_SNI);
            continue;
        }
        for (c = 0; c < C_N; c++)
            if (strcmp(t, CLS_NAME[c]) == 0 || (c == C_KW && strcmp(t, "kw") == 0)) {
                G.skip |= 1u << c;
                found = 1;
            }
        if (!found)
            return -1;
    }
    return 0;
}

static void parse_args(int argc, char **argv)
{
    enum { O_USERS = 256, O_SCALE, O_FLOWS, O_PERW, O_PKT, O_SEC, O_REP, O_LC, O_MAIN, O_SCALING, O_STAGES,
           O_ENGINE, O_HIT, O_MICRO, O_JSON, O_MEM, O_MAXRSS, O_SEED, O_KWB, O_SKIP, O_KWPK, O_KWBY,
           O_ACLCHUNK, O_ACLTHR, O_ACLSPLIT, O_PRIOTEST, O_PRIOBATCH, O_HELP };
    static const struct option lo[] = {
        {"users", required_argument, NULL, O_USERS}, {"scale", required_argument, NULL, O_SCALE},
        {"flows", required_argument, NULL, O_FLOWS}, {"flows-per-worker", no_argument, NULL, O_PERW},
        {"pkt-size", required_argument, NULL, O_PKT}, {"seconds", required_argument, NULL, O_SEC},
        {"repeat", required_argument, NULL, O_REP}, {"lcores", required_argument, NULL, O_LC},
        {"main-lcore", required_argument, NULL, O_MAIN}, {"scaling", no_argument, NULL, O_SCALING},
        {"stages", no_argument, NULL, O_STAGES}, {"engine", required_argument, NULL, O_ENGINE},
        {"hit-ratio", required_argument, NULL, O_HIT}, {"micro", no_argument, NULL, O_MICRO},
        {"json", no_argument, NULL, O_JSON}, {"mem", required_argument, NULL, O_MEM},
        {"max-rss", required_argument, NULL, O_MAXRSS}, {"seed", required_argument, NULL, O_SEED},
        {"kw-bases", required_argument, NULL, O_KWB}, {"skip-rules", required_argument, NULL, O_SKIP},
        {"kw-max-pkts", required_argument, NULL, O_KWPK}, {"kw-max-bytes", required_argument, NULL, O_KWBY},
        {"acl-chunk", required_argument, NULL, O_ACLCHUNK}, {"acl-threads", required_argument, NULL, O_ACLTHR},
        {"acl-split-ms", required_argument, NULL, O_ACLSPLIT}, {"prio-test", required_argument, NULL, O_PRIOTEST},
        {"prio-batch", required_argument, NULL, O_PRIOBATCH},
        {"help", no_argument, NULL, O_HELP}, {NULL, 0, NULL, 0},
    };
    int o, bad = 0;

    G.users = 1;
    G.scale = 1.0;
    G.flows = 1000000;
    G.pkt_size = 800;
    G.seconds = 5;
    G.repeat = 3;
    G.lc[0] = 1;
    G.nlc = 1;
    G.main_lc = -1;
    G.engine = DF_KWE_AUTO;
    G.max_rss_mb = 12000;
    G.seed = 20240601;
    memcpy(G.hit, HIT_DEF, sizeof(G.hit));
    while ((o = getopt_long(argc, argv, "h", lo, NULL)) != -1) {
        switch (o) {
        case O_USERS: G.users = (unsigned)atoi(optarg); bad |= G.users < 1 || G.users > DF_MAX_USER; break;
        case O_SCALE: G.scale = atof(optarg); bad |= !(G.scale > 0 && G.scale <= 4); break;
        case O_FLOWS: G.flows = (uint32_t)strtoul(optarg, NULL, 10); bad |= G.flows < 1 || G.flows > (1u << FLOW_IDX_BITS); break;
        case O_PERW: G.per_worker = 1; break;
        case O_PKT: G.pkt_size = (unsigned)atoi(optarg); bad |= G.pkt_size < 64 || G.pkt_size > 1500; break;
        case O_SEC: G.seconds = atof(optarg); bad |= !(G.seconds > 0 && G.seconds <= 3600); break;
        case O_REP: G.repeat = (unsigned)atoi(optarg); bad |= G.repeat < 1 || G.repeat > MAX_WIN; break;
        case O_LC: {
            int n = parse_lcores(optarg, G.lc, MAX_LC);
            bad |= n <= 0;
            G.nlc = n > 0 ? (unsigned)n : 1;
            break;
        }
        case O_MAIN: G.main_lc = atoi(optarg); bad |= G.main_lc < 0 || G.main_lc >= RTE_MAX_LCORE; break;
        case O_SCALING: G.scaling = 1; break;
        case O_STAGES: G.stages = 1; break;
        case O_KWPK:
            G_kw_max_pkts = (uint32_t)strtoul(optarg, NULL, 10);
            break;
        case O_KWBY:
            G_kw_max_bytes = (uint32_t)strtoul(optarg, NULL, 10);
            break;
        case O_ACLCHUNK: G.acl_chunk = (uint32_t)strtoul(optarg, NULL, 10); break;
        case O_ACLTHR: G.acl_threads = (unsigned)atoi(optarg); bad |= G.acl_threads > 16; break;
        case O_ACLSPLIT: {
            double ms = atof(optarg);
            bad |= ms < 0;
            G.acl_split_ns = ms == 0 ? UINT64_MAX : (uint64_t)(ms * 1e6);
            break;
        }
        case O_PRIOTEST: G.prio_test = (uint32_t)strtoul(optarg, NULL, 10); break;
        case O_PRIOBATCH: G.prio_batch = (uint32_t)strtoul(optarg, NULL, 10); break;
        case O_ENGINE:
            if (strcmp(optarg, "auto") == 0) G.engine = DF_KWE_AUTO;
            else if (strcmp(optarg, "builtin") == 0) G.engine = DF_KWE_BUILTIN;
            else if (strcmp(optarg, "hyperscan") == 0) G.engine = DF_KWE_HYPERSCAN;
            else bad = 1;
            break;
        case O_HIT: bad |= parse_hit(optarg) < 0; break;
        case O_MICRO: G.micro = 1; break;
        case O_JSON: G.json = 1; break;
        case O_MEM: G.mem_mb = (unsigned)atoi(optarg); bad |= G.mem_mb < 256; break;
        case O_MAXRSS: G.max_rss_mb = (unsigned)atoi(optarg); break;
        case O_SEED: G.seed = strtoull(optarg, NULL, 0); break;
        case O_SKIP: bad |= parse_skip(optarg) < 0; break;
        case O_KWB:
            if (strcmp(optarg, "payload") == 0) G.kw_mixed = 0;
            else if (strcmp(optarg, "mixed") == 0) G.kw_mixed = 1;
            else bad = 1;
            break;
        default: usage(); exit(o == O_HELP || o == 'h' ? 0 : 2);
        }
        if (bad) {
            fprintf(stderr, "dfbench: bad value for --%s\n", lo[o - O_USERS].name);
            usage();
            exit(2);
        }
    }
    if (optind < argc) {
        usage();
        exit(2);
    }
    if (G.engine == DF_KWE_HYPERSCAN && !df_kw_hs_available()) {
        fprintf(stderr, "dfbench: --engine hyperscan: Hyperscan support not compiled in (libhs not found)\n");
        exit(2);
    }
    for (unsigned c = 0; c < C_N; c++) {
        double v = CLS_FULL[c] * G.scale;
        G.n[c] = v < 1 ? 1 : (uint32_t)(v + 0.5);
    }
    for (unsigned c = 0, b = 1; c < C_N; c++) {
        G.idbase[c] = b;
        b += G.n[c];
    }
    /* 64/576/1500 混合：576 固定 20%，按目标平均长度求 64 与 1500 的比例 */
    G.kw_w[K_MID] = 0.2;
    G.kw_w[K_SMALL] = (0.2 * 576 + 0.8 * 1500 - G.pkt_size) / (1500.0 - 64);
    if (G.kw_w[K_SMALL] < 0)
        G.kw_w[K_SMALL] = 0;
    if (G.kw_w[K_SMALL] > 0.8)
        G.kw_w[K_SMALL] = 0.8;
    G.kw_w[K_BIG] = 0.8 - G.kw_w[K_SMALL];
}

/* DPDK 堆用量估算（MB）：规则元数据与计数、精确表、ACL、每 worker 流表与 mbuf 池 */
static unsigned mem_estimate(void)
{
    double per_user = G.scale * (140 + 460 + 1024), flows_w;
    unsigned nw = G.nlc;

    flows_w = G.per_worker ? (double)G.flows * nw : (double)G.flows;
    return (unsigned)(512 + G.users * per_user + flows_w * 520.0 / 1048576.0 + nw * 48);
}

static int eal_init(const char *prog)
{
    char lcl[512], mem[16], mainl[16];
    const char *argv[24];
    int argc = 0, pos = 0;
    cpu_set_t cs;

    if (G.main_lc < 0) {
        CPU_ZERO(&cs);
        sched_getaffinity(0, sizeof(cs), &cs);
        for (int c = 0; c < RTE_MAX_LCORE && G.main_lc < 0; c++) {
            int used = 0;
            for (unsigned i = 0; i < G.nlc; i++)
                used |= G.lc[i] == (unsigned)c;
            if (!used && CPU_ISSET(c, &cs))
                G.main_lc = c;
        }
        if (G.main_lc < 0) {
            fprintf(stderr, "dfbench: no free CPU for the main lcore; use --main-lcore\n");
            return -1;
        }
    }
    for (unsigned i = 0; i < G.nlc; i++)
        if (G.lc[i] == (unsigned)G.main_lc) {
            fprintf(stderr, "dfbench: --main-lcore must not be one of --lcores\n");
            return -1;
        }
    pos += snprintf(lcl + pos, sizeof(lcl) - (size_t)pos, "%d", G.main_lc);
    for (unsigned i = 0; i < G.nlc && pos < (int)sizeof(lcl) - 8; i++)
        pos += snprintf(lcl + pos, sizeof(lcl) - (size_t)pos, ",%u", G.lc[i]);
    if (G.mem_mb == 0)
        G.mem_mb = mem_estimate();
    snprintf(mem, sizeof(mem), "%u", G.mem_mb);
    snprintf(mainl, sizeof(mainl), "%d", G.main_lc);
    if (getenv("RUNTIME_DIRECTORY") == NULL) {
        snprintf(RTDIR, sizeof(RTDIR), "/dev/shm/dfbench-%d", (int)getpid());
        mkdir(RTDIR, 0700);
        setenv("RUNTIME_DIRECTORY", RTDIR, 0);
    }
    argv[argc++] = prog;
    argv[argc++] = "--no-huge";
    argv[argc++] = "--no-pci";
    argv[argc++] = "--no-shconf";
    argv[argc++] = "-m";
    argv[argc++] = mem;
    argv[argc++] = "-l";
    argv[argc++] = lcl;
    argv[argc++] = "--main-lcore";
    argv[argc++] = mainl;
    argv[argc++] = "--log-level=*:warning";
    argv[argc++] = "--no-telemetry";
    if (rte_eal_init(argc, (char **)argv) < 0) {
        fprintf(stderr, "dfbench: rte_eal_init failed: %s\n", rte_strerror(rte_errno));
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    char name[32];
    uint64_t t_all = now_us();

    parse_args(argc, argv);
    OUT = G.json ? stderr : stdout;
    if (eal_init(argv[0]) < 0)
        return 1;
    G.hz = rte_get_tsc_hz();
    fprintf(OUT, "dfbench: %u user(s), scale %g, %u flows%s, avg frame %u B, lcores", G.users, G.scale, G.flows,
            G.per_worker ? " per worker" : " total", G.pkt_size);
    for (unsigned i = 0; i < G.nlc; i++)
        fprintf(OUT, " %u", G.lc[i]);
    loadavg(LOAD0, sizeof(LOAD0));
    fprintf(OUT, " (main %d), EAL -m %u MB, TSC %.3f GHz, loadavg %s\n", G.main_lc, G.mem_mb, (double)G.hz / 1e9,
            LOAD0);
    fprintf(OUT, "  rules/user:");
    for (unsigned c = 0; c < C_N; c++)
        fprintf(OUT, " %s %u%s", CLS_NAME[c], G.n[c], G.skip & (1u << c) ? "(skipped)" : "");
    fprintf(OUT, "\n  hit ratio:");
    for (unsigned c = 0; c < H_N; c++)
        fprintf(OUT, " %s %.3f", HIT_NAME[c], G.hit[c]);
    fprintf(OUT, "; size mix 64B %.1f%% 576B %.1f%% 1500B %.1f%%; keyword bases %s\n", G.kw_w[K_SMALL] * 100,
            G.kw_w[K_MID] * 100, G.kw_w[K_BIG] * 100, G.kw_mixed ? "mixed L2/L3/L4/payload" : "payload");
    fflush(OUT);

    if (setup_store() < 0 || build_templates() < 0)
        cleanup_exit(1);
    for (unsigned w = 0; w < G.nlc; w++) {
        struct wctx *wc = &WC[w];
        uint32_t cap = G.flows, scap = 1;

        wc->idx = w;
        wc->lcore = G.lc[w];
        snprintf(name, sizeof(name), "bmp%u", w);
        wc->mp = rte_pktmbuf_pool_create(name, POOL_MBUFS, 512, (uint16_t)df_mbuf_priv_size(),
                                         2048 + RTE_PKTMBUF_HEADROOM, (int)rte_lcore_to_socket_id(wc->lcore));
        while (scap < cap * 4u && scap < (1u << 24))
            scap <<= 1;
        if (scap < 65536)
            scap = 65536;
        wc->flows_cap = cap;
        wc->flows = malloc(sizeof(struct flow) * cap);
        wc->stream = malloc(sizeof(uint32_t) * scap);
        if (wc->mp == NULL || wc->flows == NULL || wc->stream == NULL) {
            fprintf(stderr, "dfbench: out of memory for worker %u (%s)\n", w, rte_strerror(rte_errno));
            cleanup_exit(1);
        }
    }

    if (G.stages) {
        static const struct { unsigned from, to; const char *label; } st[] = {
            {C_EX4, C_MASK, "S1 +exact+mask"},
            {C_KW, C_KW, "S2 +keyword"},
            {C_HOST, C_SNI, "S3 +host/url/sni"},
            {C_COMBO, C_COMBO, "S4 +combo (full)"},
        };
        if (run_config("S0 no rules", G.nlc) < 0)
            cleanup_exit(1);
        for (unsigned s = 0; s < DF_ARRAY_SIZE(st); s++) {
            unsigned any = 0;
            for (unsigned c = st[s].from; c <= st[s].to; c++)
                any |= !(G.skip & (1u << c));
            if (!any)
                continue;
            fprintf(OUT, "\n-- loading %s --\n", st[s].label);
            for (unsigned c = st[s].from; c <= st[s].to; c++)
                if (load_class(c) < 0)
                    cleanup_exit(1);
            if (run_config(st[s].label, G.nlc) < 0)
                cleanup_exit(1);
        }
    } else {
        fprintf(OUT, "\n-- loading rules --\n");
        for (unsigned c = 0; c < C_N; c++)
            if (load_class(c) < 0)
                cleanup_exit(1);
        if (G.prio_test && !(G.skip & (1u << C_MASK)) && prio_test() < 0)
            cleanup_exit(1);
        if (G.scaling) {
            for (unsigned k = 1; k <= G.nlc; k++) {
                char lb[64];
                snprintf(lb, sizeof(lb), "full, %u worker(s)", k);
                if (run_config(lb, k) < 0)
                    cleanup_exit(1);
            }
        } else if (run_config("full", G.nlc) < 0) {
            cleanup_exit(1);
        }
    }
    if (G.micro)
        run_micro();
    if (G.prio_test && !G.stages && !(G.skip & (1u << C_MASK)) && inc_commit_test() < 0)
        cleanup_exit(1);
    print_summary();
    {
        uint64_t rss, hwm;
        mem_read(&rss, &hwm);
        loadavg(LOAD1, sizeof(LOAD1));
        fprintf(OUT, "\n  memory: final RSS %" PRIu64 " MB, peak RSS %" PRIu64 " MB, DPDK heap %.0f MB "
                "(EAL -m %u); total time %.1f s; loadavg start %s / end %s\n", rss / 1024, hwm / 1024, heap_mb(),
                G.mem_mb, (double)(now_us() - t_all) / 1e6, LOAD0, LOAD1);
    }
    if (G.json)
        json_out();
    fflush(stdout);
    fflush(stderr);
    df_store_free(ST);
    df_exact_free(SH.exact);
    cleanup_exit(0);
    return 0;
}
