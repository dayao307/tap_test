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
    /*
     * 探测 worker（报文命中测试）：在控制线程上同步运行，不注册 RCU；不更新共享的命中统计，
     * 不产生 NetFlow 记录（不创建 NetFlow ring）；df_worker_set_trace 挂上记录区后记录追踪信息。
     */
    uint8_t             probe;
};

struct df_worker;

/* 控制面 -> worker 命令 */
enum df_cmd_op {
    DF_CMD_DYN_DEL = 1, DF_CMD_DYN_CLEAR_USER, DF_CMD_FLOW_CLEAR,
    DF_CMD_FLOW_QUERY,     /* 按 key 查一条流，结果写进应答区（struct df_flowq） */
    DF_CMD_FLOW_TOP,       /* 按字节数取前 arg 条流（分多轮扫描流表，不长时间停顿收包） */
};
struct df_cmd {
    uint8_t        op;
    uint8_t        user;
    uint16_t       pad;
    uint32_t       arg;
    struct df_fkey key;
    uint32_t       seq;        /* FLOW_QUERY / FLOW_TOP：请求序号 */
};

/*
 * 流查询应答区：每个 worker 一个，随 worker 创建，常驻到 df_worker_free（控制线程不分配、不释放）。
 * 控制线程：req = 新序号 -> 发命令（带同一序号）-> 等 done == 序号（最多 1 秒）-> 读结果。
 * worker：处理命令时如果 req 已经不是这个序号（控制线程超时放弃或发了新请求）就不写；否则写完结果后
 * 用 release 语义写 done。控制线程只在 done 等于自己的序号之后读：worker 按顺序处理命令，
 * 更早的请求在它之前已处理完，更新的请求还没有发出，读的时候 worker 不会再写；超时时控制线程
 * 不读也不释放应答区，迟到的应答写进常驻内存，不存在竞争。
 */
#define DF_FLOWQ_MAX 100
struct df_flowq {
    uint32_t       req;        /* 控制线程写 */
    uint32_t       done;       /* worker 写 */
    uint32_t       n;          /* 结果条数 */
    uint32_t       now;        /* worker 时钟（秒） */
    uint64_t       scanned;    /* FLOW_TOP：扫描的流数 */
    struct df_flow ent[DF_FLOWQ_MAX];   /* 流表项的拷贝；FLOW_TOP 按总字节数从大到小 */
};

/* ---------------- 探测 worker 的追踪记录（报文命中测试） ---------------- */

#define DF_TRACE_CAND 32        /* 每个用户最多记录的候选规则 */
#define DF_TRACE_HEAD 64        /* 输出报文记录前多少字节 */

/* 候选规则的来源引擎 */
enum df_trace_src {
    DF_TS_EXACT = 1,            /* 精确五元组 */
    DF_TS_ACL,                  /* 带掩码规则：头部 ACL（N4/N6），结果按流缓存 */
    DF_TS_ACL_WIDE,             /* 带掩码规则：每包 ACL（W4/W6/L2：二层、载荷长度、TCP 标志条件） */
    DF_TS_DYN,                  /* 动态规则（关键字命中后绑定的流） */
    DF_TS_KW,                   /* 关键字 */
    DF_TS_INFO,                 /* HOST/SNI/URL */
    DF_TS_COMBO,                /* 组合规则 */
};
#define DF_TS_CACHED 0x80       /* 来自流表上缓存的结果 */

/* 每个用户的处理结果 */
enum df_trace_res {
    DF_TR_NONE = 0,             /* 没有处理 */
    DF_TR_DISABLED,             /* 用户已禁用 */
    DF_TR_NOMATCH,              /* 没有命中，也没有默认动作 */
    DF_TR_FWD,                  /* 输出 */
    DF_TR_DROP_RULE,            /* 动作是丢弃 */
    DF_TR_DROP_NOPAYLOAD,       /* TCP 零载荷过滤 */
    DF_TR_DROP_FIRSTN,          /* 超过流前 N 包 */
    DF_TR_DROP_SAMPLE,          /* 采样未选中 */
    DF_TR_DROP_NOGROUP,         /* 输出端口（组）不可用 */
    DF_TR_DROP_NOMBUF,          /* 复制报文没有 mbuf */
    DF_TR_DROP_ACTION,          /* 改写失败 */
};

struct df_trace_user {
    uint8_t  ncand;
    uint8_t  cand_lost;                 /* 超过 DF_TRACE_CAND 没记下的候选数 */
    uint8_t  result;                    /* enum df_trace_res */
    uint8_t  by_default;                /* 用的是默认动作 */
    uint32_t best;                      /* 胜出规则 ridx，0 表示没有 */
    uint32_t dyn_bind;                  /* 本报文命中关键字后绑定的动态规则 ridx */
    uint16_t action;                    /* 生效动作在用户动作表里的下标 */
    uint16_t out_port;                  /* 输出端口下标 */
    uint32_t out_len;
    uint32_t cand[DF_TRACE_CAND];       /* 候选规则 ridx，按出现顺序 */
    uint8_t  src[DF_TRACE_CAND];        /* enum df_trace_src | DF_TS_CACHED */
    uint8_t  out_head[DF_TRACE_HEAD];
};

struct df_trace_rec {
    uint8_t              parsed;        /* 报文进入了处理流程 */
    uint8_t              flow;          /* 0 不建流，1 新建，2 已有，3 流表满 */
    uint8_t              dir;           /* 0 发起方向，1 应答方向 */
    uint8_t              pad;
    struct df_pkt_meta   pm;            /* 解析结果 */
    struct df_key5       key;           /* 匹配层五元组（分片报文补全端口后） */
    struct df_trace_user u[DF_MAX_USER];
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

/* 流查询应答区（见 struct df_flowq） */
struct df_flowq *df_worker_flowq(struct df_worker *w);
/* 立即处理命令队列，并把进行中的 FLOW_TOP 扫描做完（探测 worker 和测试用，只能在运行该 worker 的线程上调用） */
void df_worker_cmd_poll(struct df_worker *w);
/* 探测 worker：处理下一个报文时把追踪信息写进 t（一次只处理一个报文；NULL 表示不记录） */
void df_worker_set_trace(struct df_worker *w, struct df_trace_rec *t);
/* 探测 worker：清空流表、分片表、统计缓存和采样计数（每个 trace 请求开始前调用） */
void df_worker_probe_reset(struct df_worker *w);

#endif /* DF_WORKER_H */
