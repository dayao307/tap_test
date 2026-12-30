/* SPDX-License-Identifier: BSD-3-Clause */
/* worker：收到的每个报文在本核内完成解析、匹配、流管理和输出（run-to-completion）。 */
#ifndef DF_WORKER_H
#define DF_WORKER_H

#include <stdint.h>

#include "dp/df_dp.h"
#include "flow/df_flow.h"

struct rte_mbuf;
struct rte_mempool;
struct rte_ring;

/* mbuf 私有区：解析结果（分发模式下由分发核填好） */
struct df_mbuf_priv {
    struct df_pkt_meta pm;
    uint32_t           magic;
    uint16_t           in_port;
    uint16_t           pad;
};
#define DF_PRIV_PARSED 0x50415253u
unsigned df_mbuf_priv_size(void);

struct df_wstats {
    uint64_t rx_pkts, rx_bytes;
    uint64_t tx_pkts, tx_bytes;
    uint64_t anomaly;           /* 解析异常报文 */
    uint64_t nomatch;           /* 所有用户都未命中 */
    uint64_t drop_rule;         /* 命中丢弃动作 */
    uint64_t drop_nopayload;    /* TCP 零载荷过滤 */
    uint64_t drop_firstn;       /* 超过流前 N 包 */
    uint64_t drop_sample;
    uint64_t drop_tx;           /* 发送队列满 */
    uint64_t drop_nombuf;       /* 复制报文时没有 mbuf */
    uint64_t drop_action;       /* 改写失败（空间不足） */
    uint64_t drop_nogroup;      /* 端口组成员全部断开 */
    uint64_t copies;
    uint64_t flows_new, flows_expired, flows_full, flows_evicted;
    uint64_t kw_scans, kw_hits, dyn_binds;
    uint64_t info_found, reasm_used, reasm_fail;
    uint64_t frag_restored, frag_unknown;
    uint64_t nf_records, nf_drops;
    uint64_t drop_jumbo;        /* 多段报文无法线性化（没有足够大的 mbuf） */
    uint64_t cyc_busy;          /* 处理报文的 TSC 周期 */
    uint64_t cyc_total;         /* 主循环总 TSC 周期；cyc_busy / cyc_total 即每核负载 */
    uint64_t tx_port[DF_MAX_PORTS];
};

typedef uint16_t (*df_tx_fn)(void *ctx, uint16_t port, struct rte_mbuf **m, uint16_t n);

struct df_worker_cfg {
    unsigned            id;          /* RCU 线程号、Hyperscan scratch 下标 */
    int                 socket;
    uint32_t            flow_capacity;
    struct rte_mempool *mp;          /* 多用户复制用 */
    struct rte_mempool *mp_big;      /* 可选：线性化巨帧用的大 mbuf 池（数据区 >= 最大帧长） */
    uint32_t            nf_ring_size;    /* 0 表示不导出 NetFlow */
    uint32_t            reasm_bufs;
    uint16_t            txq[DF_MAX_PORTS];
    df_tx_fn            tx_fn;       /* 非空时代替 rte_eth_tx_burst（测试、压测用） */
    void               *tx_ctx;
    uint8_t             manual_time; /* 测试用：时间由 df_worker_set_time 控制 */
};

struct df_worker;

/* 控制面 -> worker 命令 */
enum df_cmd_op { DF_CMD_DYN_DEL = 1, DF_CMD_DYN_CLEAR_USER, DF_CMD_FLOW_CLEAR };
struct df_cmd {
    uint8_t        op;
    uint8_t        user;
    uint16_t       pad;
    uint32_t       arg;
    struct df_fkey key;
};

struct df_worker *df_worker_create(struct df_shared *sh, const struct df_worker_cfg *c,
                                   struct df_err *e);
void df_worker_free(struct df_worker *w);

void df_worker_process(struct df_worker *w, struct rte_mbuf **pkts, uint16_t n, uint16_t in_port);
void df_worker_flush(struct df_worker *w);
/* 每轮循环调用：更新时间、老化、统计落盘、处理控制命令 */
void df_worker_tick(struct df_worker *w);
void df_worker_set_time(struct df_worker *w, uint32_t now_sec);

const struct df_wstats *df_worker_stats(const struct df_worker *w);
struct rte_ring *df_worker_nf_ring(struct df_worker *w);
struct df_flow_tbl *df_worker_flows(struct df_worker *w);
int df_worker_cmd(struct df_worker *w, const struct df_cmd *c);
uint32_t df_worker_now(const struct df_worker *w);
uint64_t df_worker_unix_ms(const struct df_worker *w, uint32_t rel_sec);
/* 把统计缓存全部写回共享计数 */
void df_worker_stats_flush(struct df_worker *w);
/* lcore 主循环记账：busy 为本轮处理报文用的周期，total 为本轮总周期 */
void df_worker_account(struct df_worker *w, uint64_t busy, uint64_t total);

#endif /* DF_WORKER_H */
