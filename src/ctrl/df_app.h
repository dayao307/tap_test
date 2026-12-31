/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * dfwd 进程的全局上下文与配置。main.c、端口/lcore 模块、REST 接口模块共用。
 * 配置文件格式见 docs/04-部署与配置.md 与 conf/dfwd.example.json。
 */
#ifndef DF_APP_H
#define DF_APP_H

#include <stddef.h>
#include <stdint.h>

#include "ctrl/df_store.h"
#include "dp/df_dp.h"
#include "export/df_nf.h"

struct df_jval;
struct df_worker;
struct df_http_srv;
struct df_journal;
struct rte_mempool;
struct rte_ring;

#ifndef DF_VERSION
#define DF_VERSION "0.3.0"   /* 正常由 CMake 按 project(VERSION) 定义 */
#endif

enum df_rx_mode { DF_RX_DIRECT = 0, DF_RX_DISPATCH = 1 };
enum df_disp_hash { DF_DH_5TUPLE = 0, DF_DH_2TUPLE = 1 };

struct df_port_cfg {
    char     name[32];        /* 规则里引用的名字 */
    char     dev[64];         /* PCI 地址（0000:3b:00.0）或 vdev 名（net_null0） */
    uint8_t  rx;              /* 输入口 */
    uint8_t  tx;              /* 输出口 */
    uint16_t mtu;
    /* 运行时填写 */
    uint16_t port_id;
    int      socket;
};

struct df_group_cfg {
    char     name[32];
    unsigned n;
    char     member[DF_MAX_GROUP_MEMBERS][32];
};

struct df_user_cfg {
    char name[32];
    char token[128];          /* "token"，或 "token_env" 指定的环境变量 */
};

struct df_config {
    int      eal_argc;
    char    *eal_argv[64];          /* 指向 eal_buf */
    char     eal_buf[4096];

    uint8_t  dev_id, slot_id;
    uint8_t  match_inner;           /* "match_layer": "inner" | "outer" */
    uint8_t  rx_mode;               /* "rx_mode": "direct" | "dispatch" */
    uint8_t  disp_hash;             /* "dispatch_hash": "5tuple" | "2tuple" */
    uint16_t vxlan_ports[DF_MAX_VXLAN_PORT];
    uint8_t  n_vxlan;

    unsigned           nports;
    struct df_port_cfg ports[DF_MAX_PORTS];
    unsigned           ngroups;
    struct df_group_cfg groups[DF_MAX_GROUPS];

    char     worker_lcores[256];    /* "workers": "2-31,34-63" */
    char     dispatch_lcores[256];  /* "dispatchers": "1,33"（dispatch 模式） */
    uint16_t rx_desc, tx_desc, burst;
    uint32_t mbufs_per_socket;
    uint16_t mbuf_data_room;
    uint32_t ring_size;             /* dispatch 模式分发核 -> worker 的 ring 大小 */

    uint32_t flow_capacity;         /* 整机，按 worker 平均分 */
    uint32_t tcp_timeout, tcp_close_timeout, udp_timeout;
    uint8_t  flow_evict;            /* "on_full": "bypass" | "evict" */
    uint8_t  info_max_pkts;
    uint32_t dyn_timeout;
    uint32_t kw_max_pkts;           /* "keyword_max_pkts"：每条流只扫描前 N 个报文，0 不限 */
    uint32_t kw_max_bytes;          /* "keyword_max_bytes"：每个报文最多扫描 N 字节，0 不限 */
    uint8_t  sess_oui[3];
    uint8_t  stats_all_hits;
    uint32_t reasm_bufs;            /* 每个 worker */

    int              nf_enabled;
    struct df_nf_cfg nf;
    uint32_t         nf_active_timeout;

    struct df_store_limits lim;     /* 每个用户 */
    int      kw_engine;             /* DF_KWE_* */
    size_t   acl_max_size;
    uint32_t acl_chunk;             /* "acl_chunk_rules"：带掩码规则 ACL 分块的规则数，0 表示自动 */

    char     mgmt_listen[64];
    char     admin_token[128];      /* "admin_token"，或 "admin_token_env" 指定的环境变量 */
    char     data_dir[256];
    size_t   max_body;

    unsigned           nusers;
    struct df_user_cfg users[DF_MAX_USER];

    int      log_level;             /* "log_level": "err" | "warn" | "info" | "debug" */
};

struct df_app {
    struct df_config    cfg;
    struct df_shared    sh;
    struct df_store    *store;

    unsigned            nworkers;
    struct df_worker   *w[DF_MAX_WORKERS];
    unsigned            worker_lcore[DF_MAX_WORKERS];
    unsigned            ndisp;
    unsigned            disp_lcore[DF_MAX_WORKERS];
    struct rte_ring    *wring[DF_MAX_WORKERS];      /* dispatch 模式：每 worker 一个输入 ring */
    struct rte_mempool *pool[8];                   /* 每 NUMA 节点一个 */
    struct rte_mempool *pool_big[8];               /* MTU 超过 mbuf 数据区时：线性化巨帧用的大 mbuf 池 */

    struct df_nf_exporter *nf;
    struct df_http_srv    *http;
    struct df_journal     *jr[DF_MAX_USER];
    int                    replaying;              /* 回放日志时不再写日志 */
    char                  *encap_body[DF_MAX_USER][DF_MAX_ENCAPS + 1];
    char                  *ucfg_body[DF_MAX_USER];

    uint64_t            start_ms;
    volatile int        stop;
    uint64_t            disp_drops;                /* 分发 ring 满丢弃 */

    struct df_journal  *sysjr;                     /* <data_dir>/system.journal：运行时修改的系统设置 */
    uint8_t             nf_override;               /* netflow 设置来自运行时修改（系统日志），不是配置文件 */
    struct df_worker   *probe;                     /* 报文命中测试（trace）用的探测 worker，在控制线程上运行 */
    struct rte_mempool *probe_pool;                /* 探测 worker 的 mbuf 池（单个 mbuf 放得下最大测试报文） */
    uint32_t            flowq_seq;                 /* 流查询请求序号 */
    /* 测试用：控制线程等待 worker 应答（流查询）时每轮调用，同步驱动 worker 处理命令；为空时睡眠等待 */
    void              (*worker_poll)(struct df_app *a);
};

/* df_config.c */
void df_config_defaults(struct df_config *c);
int  df_config_parse(const char *json, size_t len, struct df_config *c, struct df_err *e);
int  df_config_load(const char *path, struct df_config *c, struct df_err *e);
/*
 * 解析 netflow 段（配置文件与 PUT /api/v1/system/netflow 共用同一套校验）：在 c 的当前值上修改
 * nf_enabled、nf、nf_active_timeout，没给的字段保持原值；失败时 c 可能已被改了一部分，调用方应在副本上解析。
 */
int  df_config_parse_netflow(const struct df_jval *o, struct df_config *c, struct df_err *e);
/* 解析 "2-5,8,10-11" 形式的 lcore 列表，返回个数 */
int  df_parse_lcores(const char *s, unsigned *out, unsigned max);

/* df_api.c：用户可以用下标或名字引用；返回下标，-1 表示不存在 */
int  df_app_user(const struct df_app *a, const char *s);

#endif /* DF_APP_H */
