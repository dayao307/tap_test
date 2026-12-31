/* SPDX-License-Identifier: BSD-3-Clause */
/* 数据面共享状态：worker 只读（RCU 保护），控制线程写。 */
#ifndef DF_DP_H
#define DF_DP_H

#include <stdint.h>

#include "rule/df_acl.h"
#include "rule/df_rule.h"

struct df_exact;
struct df_kw_db;
struct df_info_db;
struct df_combo_db;
struct rte_rcu_qsbr;

#define DF_MAX_PORTS         16
#define DF_MAX_GROUPS        32
#define DF_MAX_GROUP_MEMBERS 16
#define DF_MAX_WORKERS       128

/* 规则命中计数（每用户一个数组，按规则下标） */
struct df_rule_cnt {
    uint64_t pkts;
    uint64_t bytes;
    uint32_t last_ts;      /* UNIX 秒 */
    uint32_t pad;
};

struct df_group {
    char     name[32];
    uint8_t  n;
    uint16_t member[DF_MAX_GROUP_MEMBERS];
};

/* RCU 快照：规则库编译产物，整体替换 */
struct df_rt {
    struct df_acl_set  *acl[DF_MAX_USER][DF_ACL_NK];
    struct df_kw_db    *kw;       /* 所有用户的关键字规则和关键字原子 */
    struct df_info_db  *info;     /* HOST/SNI/URL 规则和原子 */
    struct df_combo_db *combo;
    uint8_t             kw_users;     /* 位图：有关键字规则/原子的用户 */
    uint8_t             info_users;
    uint8_t             combo_users;
    uint8_t             acl_mask[DF_MAX_USER];   /* 位图：用户有哪些 ACL 上下文 */
};

/* 每用户的稳定状态（数组地址不变，内容原子更新） */
struct df_user_sh {
    struct df_rule_meta *meta;     /* [max_rules + 1] */
    struct df_action    *act;      /* [DF_MAX_ACTIONS]，act[0] 为丢弃 */
    struct df_encap     *encap;    /* [DF_MAX_ENCAPS + 1] */
    struct df_rule_cnt  *cnt;      /* [max_rules + 1] */
    uint32_t             max_rules;
    uint32_t             gen;      /* ACL（带掩码规则）重编译后递增，使流上缓存的 ACL 结果失效 */
    uint32_t             xgen;     /* 精确五元组规则增删改后递增，使流上缓存的精确规则结果失效 */
    uint16_t             default_act;   /* 未命中时的动作下标，0 表示丢弃 */
    uint8_t              enabled;
    uint8_t              has_exact;
};

struct df_shared {
    unsigned          nusers;
    unsigned          nworkers;
    uint8_t           match_inner;     /* 全局内层/外层匹配 */
    uint8_t           dev_id, slot_id;
    uint8_t           sess_oui[3];     /* 同会话同目的 MAC 的前 3 字节 */
    uint8_t           flow_evict;      /* 流表满时淘汰最快到期的流 */
    uint8_t           stats_all_hits;  /* 统计所有命中规则，否则只统计生效规则 */
    uint8_t           info_max_pkts;   /* 每条流最多检查的带载荷报文数 */
    uint32_t          tcp_timeout, tcp_close_timeout, udp_timeout;
    uint32_t          nf_active_timeout;   /* 0 表示不导出 NetFlow */
    uint32_t          dyn_default_timeout;
    uint32_t          kw_max_pkts;     /* 每条流只对前 N 个报文做关键字扫描，0 表示不限 */
    uint32_t          kw_max_bytes;    /* 每个报文最多扫描的字节数，0 表示不限 */
    struct df_parse_cfg pcfg;

    struct df_user_sh u[DF_MAX_USER];
    struct df_exact  *exact;
    struct df_rt     *rt;              /* RCU 指针 */
    struct rte_rcu_qsbr *qs;

    uint16_t          nports;          /* 端口按配置文件顺序编号，规则和统计里用这个下标 */
    uint16_t          port_id[DF_MAX_PORTS];   /* 下标 -> DPDK port id */
    char              port_name[DF_MAX_PORTS][32];
    uint8_t           port_up[DF_MAX_PORTS];
    uint16_t          ngroups;
    struct df_group   grp[DF_MAX_GROUPS];
};

static inline const struct df_rule_meta *df_meta(const struct df_shared *sh, uint32_t ridx)
{
    return &sh->u[df_ridx_user(ridx)].meta[df_ridx_local(ridx)];
}

/* NetFlow 流记录（worker -> 导出线程） */
struct df_flowrec {
    uint8_t  family;
    uint8_t  proto;
    uint8_t  tcp_flags;
    uint8_t  pad;
    uint16_t sport, dport;
    uint16_t in_port;
    uint16_t pad2;
    uint8_t  sip[16], dip[16];
    uint64_t pkts, bytes;
    uint64_t first_ms, last_ms;    /* UNIX 毫秒 */
};

#endif /* DF_DP_H */
