/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * 每 worker 一张流表（单线程访问，无锁）：rte_hash 存双向规范化 key，
 * key 位置即流表项下标；老化用 1 秒精度的时间轮。
 */
#ifndef DF_FLOW_H
#define DF_FLOW_H

#include <stdint.h>

#include "rule/df_rule.h"

/* 8 字节对齐：rte_hash_crc 按 8 字节读取 key */
struct df_fkey {
    uint8_t  a[16], b[16];   /* 规范化：(a,pa) <= (b,pb) */
    uint16_t pa, pb;
    uint8_t  proto;
    uint8_t  family;
    uint8_t  pad[2];
} __attribute__((aligned(8)));

/* tcp_state */
#define DF_TCP_SYN    0x01
#define DF_TCP_FIN0   0x02
#define DF_TCP_FIN1   0x04
#define DF_TCP_RST    0x08

/* info_state */
#define DF_INFO_PENDING 0
#define DF_INFO_DONE    1

#define DF_FLOW_INFO_ATOMS 4

struct df_reasm;

/*
 * 流表项按访问频率排列，每项 384 字节（6 个缓存行，64 字节对齐）：
 * 第 0~3 行每个报文都会访问（查表后预取）；其余只在导出、老化和 HOST/SNI 识别时访问。
 */
struct df_flow {
    /* 第 0 行：计数、超时 */
    uint32_t last_ts;
    uint32_t expire;
    uint32_t sess_hash;
    uint8_t  init_swapped;      /* 首包相对规范化 key 是否交换了方向 */
    uint8_t  tcp_state;
    uint8_t  info_state;
    uint8_t  info_pkts;
    uint64_t pkts[2], bytes[2];
    uint32_t wslot_ts;          /* 当前所在时间轮槽对应的秒 */
    uint32_t export_ts;
    uint8_t  tcp_flags[2];
    uint8_t  ninfo_atoms;
    uint8_t  in_port;
    uint32_t pad0;
    /* 第 1 行：ACL（带掩码规则）结果缓存，按方向 */
    uint32_t gen[2][DF_MAX_USER];
    uint32_t best[2][DF_MAX_USER];
    /* 第 2 行：精确五元组结果缓存，按方向 */
    uint32_t xgen[2][DF_MAX_USER];
    uint32_t xbest[2][DF_MAX_USER];
    /* 第 3 行：动态规则、HOST/SNI/URL 结果 */
    uint32_t dyn[DF_MAX_USER];      /* 动态规则（关键字规则 ridx） */
    uint32_t dyn_exp[DF_MAX_USER];
    uint32_t info_best[DF_MAX_USER];
    uint16_t dyn_inc[DF_MAX_USER];
    uint16_t info_inc[DF_MAX_USER];
    /* 第 4~5 行 */
    uint32_t info_atoms[DF_FLOW_INFO_ATOMS];
    uint32_t prev, next;            /* 时间轮链表（下标 + 1，0 表示空） */
    uint32_t first_ts;
    uint32_t pad1;
    uint64_t exp_pkts[2], exp_bytes[2];  /* 上次导出 NetFlow 时的计数 */
    struct df_reasm *reasm;
    struct df_fkey key;
} __attribute__((aligned(64)));

struct df_flow_tbl;

typedef void (*df_flow_expire_fn)(struct df_flow_tbl *t, struct df_flow *f, void *ctx);

struct df_flow_tbl *df_flow_create(const char *name, uint32_t capacity, int socket,
                                   struct df_err *e);
void df_flow_free(struct df_flow_tbl *t);

/* 由有向 key 生成规范化 key；返回 1 表示交换了方向 */
int df_fkey_make(struct df_fkey *fk, const struct df_key5 *k);
uint32_t df_fkey_hash(const struct df_fkey *fk);

/* 批量查找，n <= 64；idx[i] < 0 表示没有 */
void df_flow_lookup_bulk(struct df_flow_tbl *t, const struct df_fkey **keys, unsigned n,
                         int32_t *idx);
/* 查找或新建；*created 置 1 表示新建。表满返回 -1 */
int32_t df_flow_get_or_add(struct df_flow_tbl *t, const struct df_fkey *k, uint32_t now,
                           int *created);
struct df_flow *df_flow_at(struct df_flow_tbl *t, int32_t idx);

/* 设置到期时间；比当前所在槽更早时重新挂链 */
void df_flow_set_expire(struct df_flow_tbl *t, int32_t idx, uint32_t expire);
/* 删除一条流（会调用 expire 回调） */
void df_flow_delete(struct df_flow_tbl *t, int32_t idx);
void df_flow_set_expire_cb(struct df_flow_tbl *t, df_flow_expire_fn fn, void *ctx);

/* 处理到期的流，最多 budget 条，返回处理数 */
unsigned df_flow_age(struct df_flow_tbl *t, uint32_t now, unsigned budget);
/* 表满时淘汰最快到期的一条，成功返回 0 */
int df_flow_evict_one(struct df_flow_tbl *t, uint32_t now);

uint32_t df_flow_count(const struct df_flow_tbl *t);
uint32_t df_flow_capacity(const struct df_flow_tbl *t);
/* 遍历（控制面只读查询用） */
int32_t df_flow_next(struct df_flow_tbl *t, int32_t from);

#endif /* DF_FLOW_H */
