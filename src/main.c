/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * dfwd：分流系统数据面主程序。
 *
 *   dfwd -c <配置文件> [--check] [--duration 秒] [-- 额外 EAL 参数]
 *
 * 流程：加载配置 -> EAL -> 分配 worker/分发核 lcore -> 每 socket 一个 mbuf 池 -> 端口 ->
 * 共享状态、RCU、精确表、规则库、worker、分发 ring、探测 worker（trace）-> REST 接口（回放日志）-> NetFlow ->
 * 启动 lcore -> 主循环处理 REST 请求、每秒刷新链路 -> 收到 SIGINT/SIGTERM 或 --duration 到期后退出。
 */
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <rte_eal.h>
#include <rte_errno.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_rcu_qsbr.h>
#include <rte_ring.h>
#include <rte_version.h>

#include "ctrl/df_api.h"
#include "ctrl/df_app.h"
#include "ctrl/df_store.h"
#include "dp/df_lcore.h"
#include "dp/df_port.h"
#include "dp/df_worker.h"
#include "export/df_nf.h"
#include "rule/df_exact.h"

#define NPOOLS        ((unsigned)DF_ARRAY_SIZE(((struct df_app *)0)->pool))
#define NF_RING_SIZE  16384
#define POOL_CACHE    256
#define MAX_DURATION  (366u * 86400u)

static volatile sig_atomic_t g_quit;

static void on_signal(int sig)
{
    (void)sig;
    g_quit = 1;
}

struct opts {
    const char *cfg;
    int         check;
    uint64_t    duration;     /* 秒，0 表示一直运行 */
    int         nextra;
    char      **extra;        /* "--" 之后的 EAL 参数 */
};

static void usage(FILE *f)
{
    fprintf(f,
            "usage: dfwd -c <config.json> [--check] [--duration <seconds>] [-- <extra EAL args>]\n"
            "  -c, --config FILE   configuration file (see conf/dfwd.example.json)\n"
            "      --check         validate the configuration and exit\n"
            "      --duration N    stop after N seconds (for tests)\n"
            "  -h, --help          show this help\n"
            "  -V, --version       show the version\n");
}

/* 返回 0 继续运行，1 正常退出（帮助、版本），-1 参数错误 */
static int parse_opts(int argc, char **argv, struct opts *o)
{
    memset(o, 0, sizeof(*o));
    for (int i = 1; i < argc; i++) {
        const char *s = argv[i];

        if (strcmp(s, "--") == 0) {
            o->extra = argv + i + 1;
            o->nextra = argc - i - 1;
            break;
        }
        if (strcmp(s, "-c") == 0 || strcmp(s, "--config") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "dfwd: %s needs a file name\n", s);
                return -1;
            }
            o->cfg = argv[++i];
        } else if (strcmp(s, "--check") == 0) {
            o->check = 1;
        } else if (strcmp(s, "--duration") == 0) {
            const char *v = i + 1 < argc ? argv[++i] : "";
            char *end;
            unsigned long long n;

            errno = 0;
            n = strtoull(v, &end, 10);
            if (v[0] < '0' || v[0] > '9' || errno != 0 || *end != '\0' || n == 0 || n > MAX_DURATION) {
                fprintf(stderr, "dfwd: --duration needs 1..%u seconds\n", MAX_DURATION);
                return -1;
            }
            o->duration = n;
        } else if (strcmp(s, "-h") == 0 || strcmp(s, "--help") == 0) {
            usage(stdout);
            return 1;
        } else if (strcmp(s, "-V") == 0 || strcmp(s, "--version") == 0) {
            printf("dfwd %s\n", DF_VERSION);
            return 1;
        } else {
            fprintf(stderr, "dfwd: unknown option '%s'\n", s);
            usage(stderr);
            return -1;
        }
    }
    if (o->cfg == NULL) {
        fprintf(stderr, "dfwd: -c <config.json> is required\n");
        usage(stderr);
        return -1;
    }
    return 0;
}

static uint64_t mono_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint64_t real_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int is_disp(const struct df_app *a, unsigned lc)
{
    for (unsigned i = 0; i < a->ndisp; i++)
        if (a->disp_lcore[i] == lc)
            return 1;
    return 0;
}

static int lcore_usable(unsigned lc, const char *field, struct df_err *e)
{
    if (!rte_lcore_is_enabled(lc)) {
        DF_ERRF(e, "%s: lcore %u is not enabled in the EAL lcore list (-l/--lcores)", field, lc);
        return -1;
    }
    if (lc == rte_get_main_lcore()) {
        DF_ERRF(e, "%s: lcore %u is the EAL main lcore (it runs the control plane)", field, lc);
        return -1;
    }
    return 0;
}

static void fmt_lcores(const unsigned *l, unsigned n, char *buf, size_t len)
{
    size_t off = 0;

    buf[0] = '\0';
    for (unsigned i = 0; i < n && off < len; i++) {
        unsigned j = i;

        while (j + 1 < n && l[j + 1] == l[j] + 1)
            j++;
        if (j > i)
            off += (size_t)snprintf(buf + off, len - off, "%s%u-%u", off ? "," : "", l[i], l[j]);
        else
            off += (size_t)snprintf(buf + off, len - off, "%s%u", off ? "," : "", l[i]);
        i = j;
    }
    if (n == 0)
        snprintf(buf, len, "none");
}

/* worker 与分发核的 lcore：都不能是主 lcore；workers 为空时用其余所有 lcore */
static int pick_lcores(struct df_app *a, struct df_err *e)
{
    const struct df_config *c = &a->cfg;
    char wl[512], dl[512];
    unsigned lc, idle = 0;
    int n;

    a->ndisp = 0;
    if (c->rx_mode == DF_RX_DISPATCH) {
        n = df_parse_lcores(c->dispatch_lcores, a->disp_lcore, DF_MAX_WORKERS);
        if (n <= 0) {
            DF_ERRF(e, "dispatchers: no lcores");
            return -1;
        }
        a->ndisp = (unsigned)n;
        for (unsigned i = 0; i < a->ndisp; i++)
            if (lcore_usable(a->disp_lcore[i], "dispatchers", e) < 0)
                return -1;
    } else if (c->dispatch_lcores[0]) {
        DF_WARN("dispatchers \"%s\" ignored: rx_mode is direct", c->dispatch_lcores);
    }

    if (c->worker_lcores[0]) {
        n = df_parse_lcores(c->worker_lcores, a->worker_lcore, DF_MAX_WORKERS);
        if (n <= 0) {
            DF_ERRF(e, "workers: no lcores");
            return -1;
        }
        a->nworkers = (unsigned)n;
        for (unsigned i = 0; i < a->nworkers; i++) {
            if (lcore_usable(a->worker_lcore[i], "workers", e) < 0)
                return -1;
            if (is_disp(a, a->worker_lcore[i])) {
                DF_ERRF(e, "workers: lcore %u is also a dispatcher", a->worker_lcore[i]);
                return -1;
            }
        }
    } else {
        a->nworkers = 0;
        RTE_LCORE_FOREACH_WORKER(lc) {
            if (is_disp(a, lc))
                continue;
            if (a->nworkers == DF_MAX_WORKERS) {
                DF_WARN("more than %d worker lcores available, the rest stay idle", DF_MAX_WORKERS);
                break;
            }
            a->worker_lcore[a->nworkers++] = lc;
        }
    }
    if (a->nworkers == 0) {
        DF_ERRF(e, "no worker lcores: the EAL lcore list (-l) needs lcores besides the main lcore%s",
                a->ndisp ? " and the dispatchers" : "");
        return -1;
    }
    RTE_LCORE_FOREACH_WORKER(lc) {
        int used = is_disp(a, lc);

        for (unsigned i = 0; i < a->nworkers && !used; i++)
            used = a->worker_lcore[i] == lc;
        idle += !used;
    }
    fmt_lcores(a->worker_lcore, a->nworkers, wl, sizeof(wl));
    fmt_lcores(a->disp_lcore, a->ndisp, dl, sizeof(dl));
    DF_INFO("lcores: main %u, %u worker(s) [%s], %u dispatcher(s) [%s], %u idle", rte_get_main_lcore(),
            a->nworkers, wl, a->ndisp, dl, idle);
    return 0;
}

/* 每个用到的 socket 一个 mbuf 池（RX 队列用轮询它的 lcore 所在 socket 的池） */
static int make_pools(struct df_app *a, struct df_err *e)
{
    const struct df_config *c = &a->cfg;
    unsigned rxq[NPOOLS], nrx_ports = 0;
    uint8_t used[NPOOLS];

    memset(rxq, 0, sizeof(rxq));
    memset(used, 0, sizeof(used));
    for (unsigned i = 0; i < c->nports; i++)
        nrx_ports += c->ports[i].rx;
    for (unsigned i = 0; i < a->nworkers + a->ndisp; i++) {
        int is_w = i < a->nworkers;
        unsigned lc = is_w ? a->worker_lcore[i] : a->disp_lcore[i - a->nworkers];
        unsigned s = rte_lcore_to_socket_id(lc);

        if (s == (unsigned)SOCKET_ID_ANY)
            s = 0;
        if (s >= NPOOLS) {
            DF_ERRF(e, "lcore %u is on socket %u, only %u sockets supported", lc, s, NPOOLS);
            return -1;
        }
        used[s] = 1;
        /* 轮询 RX 队列的 lcore：direct 模式是 worker，dispatch 模式是分发核 */
        if (is_w == (c->rx_mode != DF_RX_DISPATCH))
            rxq[s] += nrx_ports;
    }
    for (unsigned s = 0; s < NPOOLS; s++) {
        char name[RTE_MEMPOOL_NAMESIZE];
        uint64_t need = (uint64_t)rxq[s] * c->rx_desc;
        uint64_t mb = (uint64_t)c->mbufs_per_socket *
                      (sizeof(struct rte_mbuf) + df_mbuf_priv_size() + c->mbuf_data_room) >> 20;

        if (!used[s])
            continue;
        snprintf(name, sizeof(name), "df_mbuf_%u", s);
        a->pool[s] = rte_pktmbuf_pool_create(name, c->mbufs_per_socket, POOL_CACHE,
                                             (uint16_t)df_mbuf_priv_size(), c->mbuf_data_room, (int)s);
        if (a->pool[s] == NULL) {
            DF_ERRF(e, "mbuf pool on socket %u (%u mbufs, %" PRIu64 " MB): %s", s,
                    c->mbufs_per_socket, mb, rte_strerror(rte_errno));
            return -1;
        }
        DF_INFO("mbuf pool %s: %u mbufs x %u bytes data room (%" PRIu64 " MB), socket %u", name,
                c->mbufs_per_socket, c->mbuf_data_room, mb, s);
        if (need + 4096 > c->mbufs_per_socket)
            DF_WARN("mbuf pool %s: RX rings on socket %u need %" PRIu64 " mbufs, only %u configured "
                    "(mbufs_per_socket)", name, s, need, c->mbufs_per_socket);
    }
    /* 巨帧会以多段 mbuf 收进来；worker 需要把它拷成单段，准备一个数据区足够大的小池 */
    {
        unsigned max_frame = 0;
        for (unsigned i = 0; i < c->nports; i++)
            if (c->ports[i].mtu + 26u > max_frame)
                max_frame = c->ports[i].mtu + 26u;
        if (max_frame + RTE_PKTMBUF_HEADROOM > c->mbuf_data_room) {
            unsigned room = ((max_frame + 1023) & ~1023u) + RTE_PKTMBUF_HEADROOM;
            for (unsigned s = 0; s < NPOOLS; s++) {
                char name[RTE_MEMPOOL_NAMESIZE];
                if (!used[s])
                    continue;
                snprintf(name, sizeof(name), "df_big_%u", s);
                a->pool_big[s] = rte_pktmbuf_pool_create(name, 8191, POOL_CACHE,
                                                         (uint16_t)df_mbuf_priv_size(), (uint16_t)room, (int)s);
                if (a->pool_big[s] == NULL) {
                    DF_ERRF(e, "jumbo mbuf pool on socket %u: %s", s, rte_strerror(rte_errno));
                    return -1;
                }
                DF_INFO("mbuf pool %s: 8191 mbufs x %u bytes for frames up to %u bytes", name, room, max_frame);
            }
        }
    }
    return 0;
}

/* a->sh 里除端口以外的字段（端口由 df_port_init_all 填） */
static void fill_shared(struct df_app *a)
{
    const struct df_config *c = &a->cfg;
    struct df_shared *sh = &a->sh;

    sh->nusers = c->nusers;
    sh->nworkers = a->nworkers;
    sh->match_inner = c->match_inner;
    sh->dev_id = c->dev_id;
    sh->slot_id = c->slot_id;
    memcpy(sh->sess_oui, c->sess_oui, sizeof(sh->sess_oui));
    sh->flow_evict = c->flow_evict;
    sh->stats_all_hits = c->stats_all_hits;
    sh->info_max_pkts = c->info_max_pkts;
    sh->tcp_timeout = c->tcp_timeout;
    sh->tcp_close_timeout = c->tcp_close_timeout;
    sh->udp_timeout = c->udp_timeout;
    sh->nf_active_timeout = c->nf_enabled ? c->nf_active_timeout : 0;
    sh->dyn_default_timeout = c->dyn_timeout;
    sh->kw_max_pkts = c->kw_max_pkts;
    sh->kw_max_bytes = c->kw_max_bytes;
    memset(&sh->pcfg, 0, sizeof(sh->pcfg));
    for (unsigned i = 0; i < c->n_vxlan && i < DF_MAX_VXLAN_PORT; i++)
        sh->pcfg.vxlan_port[i] = c->vxlan_ports[i];
    sh->pcfg.n_vxlan_port = (uint8_t)DF_MIN(c->n_vxlan, DF_MAX_VXLAN_PORT);

    sh->ngroups = (uint16_t)c->ngroups;
    for (unsigned g = 0; g < c->ngroups; g++) {
        const struct df_group_cfg *gc = &c->groups[g];

        snprintf(sh->grp[g].name, sizeof(sh->grp[g].name), "%s", gc->name);
        sh->grp[g].n = 0;
        for (unsigned k = 0; k < gc->n; k++)
            for (unsigned p = 0; p < c->nports; p++)
                if (strcmp(c->ports[p].name, gc->member[k]) == 0) {
                    sh->grp[g].member[sh->grp[g].n++] = (uint16_t)p;
                    break;
                }
    }
}

static int make_tables(struct df_app *a, struct df_err *e)
{
    const struct df_config *c = &a->cfg;
    struct df_store_cfg sc;
    size_t qsz = rte_rcu_qsbr_get_memsize(a->nworkers);

    a->sh.qs = rte_zmalloc("df_qsbr", qsz, RTE_CACHE_LINE_SIZE);
    if (a->sh.qs == NULL || rte_rcu_qsbr_init(a->sh.qs, a->nworkers) != 0) {
        DF_ERRF(e, "RCU init for %u workers failed", a->nworkers);
        return -1;
    }
    /* 精确表所有用户共用，容量 = 用户数 x 每用户上限 */
    a->sh.exact = df_exact_create("dfx", c->nusers * c->lim.exact4, c->nusers * c->lim.exact6,
                                  a->sh.qs, SOCKET_ID_ANY, e);
    if (a->sh.exact == NULL)
        return -1;
    memset(&sc, 0, sizeof(sc));
    sc.nusers = c->nusers;
    sc.lim = c->lim;
    /* Hyperscan scratch 每线程一份：真实 worker 加上报文命中测试的探测 worker（下标 nworkers） */
    sc.nworkers = a->nworkers + 1;
    sc.kw_engine = c->kw_engine;
    sc.acl_max_size = c->acl_max_size;
    sc.acl_chunk = c->acl_chunk;
    sc.socket = SOCKET_ID_ANY;
    a->store = df_store_create(&a->sh, &sc, e);
    return a->store ? 0 : -1;
}

static int make_workers(struct df_app *a, struct df_err *e)
{
    const struct df_config *c = &a->cfg;
    /* 整机容量按 worker 平均分，留 25% 余量（RSS 不会绝对均匀） */
    uint64_t cap = ((uint64_t)c->flow_capacity * 5 + 4ull * a->nworkers - 1) / (4ull * a->nworkers);

    if (cap > UINT32_MAX)
        cap = UINT32_MAX;
    for (unsigned i = 0; i < a->nworkers; i++) {
        unsigned s = rte_lcore_to_socket_id(a->worker_lcore[i]);
        struct df_worker_cfg wc;

        if (s == (unsigned)SOCKET_ID_ANY)
            s = 0;
        memset(&wc, 0, sizeof(wc));
        wc.id = i;
        wc.socket = (int)s;
        wc.flow_capacity = (uint32_t)cap;
        wc.mp = s < NPOOLS ? a->pool[s] : NULL;
        wc.mp_big = s < NPOOLS ? a->pool_big[s] : NULL;
        /* NetFlow ring 一直创建（每个 worker 16384 x 80 字节），运行时才能通过 REST 打开导出 */
        wc.nf_ring_size = NF_RING_SIZE;
        wc.reasm_bufs = c->reasm_bufs;
        for (unsigned p = 0; p < DF_MAX_PORTS; p++)
            wc.txq[p] = (uint16_t)i;      /* worker i 独占每个端口的 TX 队列 i */
        if (wc.mp == NULL) {
            DF_ERRF(e, "worker %u: no mbuf pool on socket %u", i, s);
            return -1;
        }
        a->w[i] = df_worker_create(&a->sh, &wc, e);
        if (a->w[i] == NULL)
            return -1;
        if (c->rx_mode == DF_RX_DISPATCH) {
            char name[RTE_RING_NAMESIZE];

            snprintf(name, sizeof(name), "df_wring_%u", i);
            /* 多个分发核入队，worker 单独出队 */
            a->wring[i] = rte_ring_create(name, c->ring_size, (int)s, RING_F_SC_DEQ);
            if (a->wring[i] == NULL) {
                DF_ERRF(e, "worker %u: ring create failed: %s", i, rte_strerror(rte_errno));
                return -1;
            }
        }
    }
    DF_INFO("%u worker(s): flow table %" PRIu64 " entries each (%u total configured), reasm bufs %u, "
            "netflow ring %u (%zu KB each)", a->nworkers, cap, c->flow_capacity, c->reasm_bufs, NF_RING_SIZE,
            (size_t)NF_RING_SIZE * sizeof(struct df_flowrec) / 1024);
    return 0;
}

static void log_totals(const struct df_app *a)
{
    struct df_wstats t;

    memset(&t, 0, sizeof(t));
    for (unsigned i = 0; i < a->nworkers; i++) {
        const struct df_wstats *s;

        if (a->w[i] == NULL)
            continue;
        s = df_worker_stats(a->w[i]);
        DF_INFO("worker %u: rx %" PRIu64 " tx %" PRIu64 " nomatch %" PRIu64 " drop_tx %" PRIu64
                " flows_new %" PRIu64, i, s->rx_pkts, s->tx_pkts, s->nomatch, s->drop_tx, s->flows_new);
        t.rx_pkts += s->rx_pkts;
        t.tx_pkts += s->tx_pkts;
        t.anomaly += s->anomaly;
        t.drop_tx += s->drop_tx;
        t.drop_nombuf += s->drop_nombuf;
    }
    DF_INFO("total: rx %" PRIu64 " tx %" PRIu64 " anomaly %" PRIu64 " drop_tx %" PRIu64
            " drop_nombuf %" PRIu64 " dispatch_drops %" PRIu64, t.rx_pkts, t.tx_pkts, t.anomaly,
            t.drop_tx, t.drop_nombuf, __atomic_load_n(&a->disp_drops, __ATOMIC_RELAXED));
}

/* 按创建的逆序释放；各指针为空表示没有创建 */
static void teardown(struct df_app *a, int api_up, int ports_up)
{
    df_nf_stop(a->nf);
    a->nf = NULL;
    if (api_up)
        df_api_close(a);
    if (ports_up) {
        df_port_log_stats(a);
        df_port_close_all(a);
    }
    for (unsigned i = 0; i < DF_MAX_WORKERS; i++) {
        df_worker_free(a->w[i]);
        a->w[i] = NULL;
        rte_ring_free(a->wring[i]);
        a->wring[i] = NULL;
    }
    df_trace_close(a);
    df_store_free(a->store);
    a->store = NULL;
    df_exact_free(a->sh.exact);
    a->sh.exact = NULL;
    rte_free(a->sh.qs);
    a->sh.qs = NULL;
    for (unsigned s = 0; s < NPOOLS; s++) {
        rte_mempool_free(a->pool[s]);
        rte_mempool_free(a->pool_big[s]);
        a->pool[s] = NULL;
        a->pool_big[s] = NULL;
    }
}

static int run(struct df_app *a, const struct opts *o)
{
    struct df_config *c = &a->cfg;
    struct df_err e = {{0}};
    int api_up = 0, ports_up = 0, launched = 0, rc = 1;
    uint64_t t0, next_link, end;

    if (pick_lcores(a, &e) < 0 || make_pools(a, &e) < 0)
        goto out;
    ports_up = 1;
    if (df_port_init_all(a, &e) < 0)
        goto out;
    fill_shared(a);
    if (g_quit)
        goto stopped;
    if (make_tables(a, &e) < 0 || make_workers(a, &e) < 0)
        goto out;
    /* 报文命中测试用的探测 worker：在控制线程上运行（REST 请求里同步处理），不占 lcore。
     * 创建失败只影响 trace 接口（返回 503），不影响启动 */
    if (df_trace_init(a, &e) < 0) {
        DF_WARN("trace: probe worker not available: %s", e.msg);
        e.msg[0] = '\0';
    }
    api_up = 1;
    if (df_api_init(a, &e) < 0)
        goto out;
    /* netflow 设置可能已被系统日志（运行时修改）覆盖 */
    if (c->nf_enabled) {
        a->nf = df_nf_start(&c->nf, a->w, a->nworkers, &e);
        if (a->nf == NULL)
            goto out;
        DF_INFO("netflow v%d export to %u collector(s), active timeout %u s", c->nf.version,
                c->nf.ncollectors, c->nf_active_timeout);
    }
    if (g_quit)
        goto stopped;
    if (df_lcore_launch_all(a, &e) < 0)
        goto out;
    launched = 1;
    DF_INFO("dfwd %s running: rx_mode %s, match %s layer, %u ports, %u users%s%s", DF_VERSION,
            c->rx_mode == DF_RX_DISPATCH ? "dispatch" : "direct", c->match_inner ? "inner" : "outer",
            c->nports, c->nusers, c->mgmt_listen[0] ? ", REST on " : "", c->mgmt_listen);

    t0 = mono_ms();
    next_link = t0 + 1000;
    end = o->duration ? t0 + o->duration * 1000 : 0;
    while (!g_quit) {
        uint64_t before = mono_ms(), now;
        int r = df_api_poll(a, 200);

        now = mono_ms();
        /* 没有监听或出错时 df_api_poll 可能立即返回，避免空转 */
        if (r <= 0 && now - before < 5) {
            usleep(100 * 1000);
            now = mono_ms();
        }
        if (now >= next_link) {
            df_port_link_update(a);
            next_link = now + 1000;
        }
        if (end && now >= end) {
            DF_INFO("--duration %" PRIu64 " s reached", o->duration);
            break;
        }
    }
stopped:
    if (g_quit)
        DF_INFO("signal received, stopping");
    rc = 0;
out:
    if (rc != 0 && e.msg[0])
        DF_ERR("%s", e.msg);
    a->stop = 1;
    if (launched) {
        df_lcore_wait_all(a);
        log_totals(a);
    }
    teardown(a, api_up, ports_up);
    return rc;
}

int main(int argc, char **argv)
{
    struct sigaction sa;
    struct opts o;
    struct df_app *a;
    struct df_err e = {{0}};
    char **eargv;
    int eargc, n, rc;

    rc = parse_opts(argc, argv, &o);
    if (rc != 0)
        return rc > 0 ? 0 : 2;

    a = calloc(1, sizeof(*a));
    if (a == NULL) {
        fprintf(stderr, "dfwd: out of memory\n");
        return 1;
    }
    if (df_config_load(o.cfg, &a->cfg, &e) < 0) {
        fprintf(stderr, "dfwd: config %s: %s\n", o.cfg, e.msg);
        free(a);
        return 1;
    }
    df_log_level = a->cfg.log_level;
    if (o.check) {
        printf("dfwd: config %s OK: %u ports, %u port groups, %u users, rx_mode %s, workers \"%s\"\n",
               o.cfg, a->cfg.nports, a->cfg.ngroups, a->cfg.nusers,
               a->cfg.rx_mode == DF_RX_DISPATCH ? "dispatch" : "direct",
               a->cfg.worker_lcores[0] ? a->cfg.worker_lcores : "auto");
        free(a);
        return 0;
    }
    a->start_ms = real_ms();

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);    /* REST 客户端提前断开时 write 不能杀掉进程 */

    /* EAL 参数 = 配置里的 eal + 命令行 "--" 之后的参数；rte_eal_init 会重排 argv，用副本 */
    eargc = a->cfg.eal_argc + o.nextra;
    eargv = calloc((size_t)eargc + 1, sizeof(*eargv));
    if (eargv == NULL) {
        fprintf(stderr, "dfwd: out of memory\n");
        free(a);
        return 1;
    }
    for (int i = 0; i < a->cfg.eal_argc; i++)
        eargv[i] = a->cfg.eal_argv[i];
    for (int i = 0; i < o.nextra; i++)
        eargv[a->cfg.eal_argc + i] = o.extra[i];
    n = rte_eal_init(eargc, eargv);
    if (n < 0) {
        fprintf(stderr, "dfwd: EAL init failed: %s\n", rte_strerror(rte_errno));
        free(eargv);
        free(a);
        return 1;
    }
    if (n < eargc - 1)
        DF_WARN("%d argument(s) after the EAL options ignored", eargc - 1 - n);
    DF_INFO("dfwd %s, %s, config %s", DF_VERSION, rte_version(), o.cfg);

    rc = g_quit ? 0 : run(a, &o);

    rte_eal_cleanup();
    memset(a->cfg.admin_token, 0, sizeof(a->cfg.admin_token));
    for (unsigned i = 0; i < DF_MAX_USER; i++)
        memset(a->cfg.users[i].token, 0, sizeof(a->cfg.users[i].token));
    free(eargv);
    free(a);
    DF_INFO("dfwd exit %d", rc);
    return rc;
}
