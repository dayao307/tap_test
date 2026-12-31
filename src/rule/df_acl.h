/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * 带掩码五元组与报文特征规则（rte_acl）。每个用户 5 个类别：
 *   N4/N6：只含五元组字段，结果可按流缓存；
 *   W4/W6：含二层、载荷长度、TCP 标志字段，每包查找；
 *   L2   ：非 IP 报文使用，只放不含 IP/协议/端口条件的规则。
 *
 * 每个类别的规则组成一个 set。set 由若干块组成，每块编译成一个 rte_acl 上下文：
 * 规则按 rte_acl 的字段野度排序后切块（每块最多 chunk 条），单块编译时间超过上限或编译失败时
 * 对半拆分。rte_acl 每个 category 只返回编译时优先级最高的一条，块之间按 meta 里的当前优先级
 * 取最优，所以优先级调整只需重编译成员优先级变了的块，其余块由新旧 set 共享（引用计数）。
 */
#ifndef DF_ACL_H
#define DF_ACL_H

#include <stddef.h>
#include <stdint.h>

#include "rule/df_rule.h"

struct rte_acl_ctx;

enum df_acl_kind { DF_ACL_N4 = 0, DF_ACL_N6, DF_ACL_W4, DF_ACL_W6, DF_ACL_L2, DF_ACL_NK };

#define DF_ACL_INBUF 64

struct df_acl_in {
    uint32_t ridx;
    uint32_t prio;
    const struct df_mask_spec *s;
};

/* 规则应进入哪些上下文（位图，bit = enum df_acl_kind） */
unsigned df_acl_kinds_of(const struct df_mask_spec *s);

/* N4/N6 每块规则数的自动值（配置 acl_chunk_rules 为 0 时） */
#define DF_ACL_CHUNK_AUTO 8192

/*
 * 块：成员（ridx、编译时的优先级、规格指针）和编译出的 rte_acl 上下文。
 * 规格指针指向规则库里的规格，块被替换并过了 RCU 宽限期之后规则才能释放。
 */
struct df_acl_chunk;

struct df_acl_set {
    uint32_t              n;        /* rte_acl 上下文数（每块一个） */
    uint32_t              nrules;
    uint32_t              kind;
    uint32_t              base_avg; /* 上次从头切块后的平均每块规则数，增量更新据此判断块是否越来越碎 */
    struct rte_acl_ctx  **ctx;      /* [n]，df_acl_classify 依次查找 */
    struct df_acl_chunk **chunk;    /* [n] */
};

/* 编译一个 set：不按条数分块，只在编译失败或超时时拆分（测试和工具用） */
struct df_acl_set *df_acl_build(unsigned kind, const char *name, const struct df_acl_in *rules,
                                uint32_t n, size_t max_size, int socket, struct df_err *e);
/* 释放 set：块的引用计数减一，归零的块连同 rte_acl 上下文一起释放（只在控制线程调用） */
void df_acl_free(struct df_acl_set *set);

/*
 * 一批 set 的编译（一次发布）：先逐个登记，再由 df_acl_batch_run 把所有待编译的块并行编译。
 * 只在控制线程调用；编译线程只读成员列表和规格，写各自块的上下文。
 */
struct df_acl_batch;

struct df_acl_batch *df_acl_batch_new(size_t max_size, int socket, struct df_err *e);
/*
 * 新 set：规则按野度排序后切成每块最多 chunk 条（0 表示不按条数切），name 为上下文名前缀。
 * 返回 set 在本批里的下标，失败返回 -1。n 为 0 时得到空 set（take 返回 NULL）。
 */
int df_acl_batch_build(struct df_acl_batch *b, unsigned kind, const char *name,
                       const struct df_acl_in *rules, uint32_t n, uint32_t chunk, struct df_err *e);
/*
 * 优先级调整：old 里有成员的编译时优先级与 meta[local].prio 不同的块，用 meta 里的当前优先级
 * 重编译；其余块与 old 共享。*nstale 为要重编译的块数（0 表示 old 仍然正确）。返回下标或 -1。
 */
int df_acl_batch_reprio(struct df_acl_batch *b, const struct df_acl_set *old, const char *name,
                        const struct df_rule_meta *meta, uint32_t *nstale, struct df_err *e);
/*
 * 提交：在 old 的基础上去掉 keep() 返回 0 的成员、加入 add[nadd]（按野度插进键范围对应的块），
 * 成员有增删的块重编译（超过 chunk 条时再切开），成员优先级与 meta 不一致的块按当前优先级重编译，
 * 其余块与 old 共享。半数以上的块要重编译时整类重新切块（初始块大小沿用原来的平均值）；平均每块
 * 规则数比上次从头切块时少了 20% 以上（拆分、删除使块变碎）时从头切块。old 为 NULL 时等同
 * df_acl_batch_build。*nchanged 为要重编译的块数（0 表示 old 不变）。返回下标或 -1。
 */
typedef int (*df_acl_keep_fn)(void *ctx, uint32_t ridx, const struct df_mask_spec *s);
int df_acl_batch_update(struct df_acl_batch *b, unsigned kind, const struct df_acl_set *old, const char *name,
                        df_acl_keep_fn keep, void *kctx, const struct df_acl_in *add, uint32_t nadd,
                        const struct df_rule_meta *meta, uint32_t chunk, uint32_t *nchanged, struct df_err *e);
/* 第 i 个 set 登记的规则数（校验用）；丢弃第 i 个 set（释放它的新块） */
uint32_t df_acl_batch_nrules(const struct df_acl_batch *b, int i);
void df_acl_batch_drop(struct df_acl_batch *b, int i);
/* 并行编译本批所有待编译的块；失败时本批作废（df_acl_batch_free 释放已编译的部分） */
int df_acl_batch_run(struct df_acl_batch *b, struct df_err *e);
/*
 * 取出第 i 个 set（run 成功之后），所有权交给调用方；没有规则时 *out 为 NULL。
 * 返回 0，内存不足返回 -1（本批其余部分仍由 df_acl_batch_free 释放）。
 */
int df_acl_batch_take(struct df_acl_batch *b, int i, struct df_acl_set **out);
void df_acl_batch_free(struct df_acl_batch *b);

/*
 * 调优：threads 为编译线程数上限（0 = 自动：8 与"控制线程可用的空闲 CPU 数 + 1"取小）；split_ns 为
 * N4/N6 单块编译线程 CPU 时间的上限（0 = 默认 DF_ACL_SPLIT_MS，UINT64_MAX = 不按时间拆分），
 * W4/W6/L2 用它的 2 倍。只在控制线程调用。
 */
#define DF_ACL_SPLIT_MS 300
void df_acl_tune(unsigned threads, uint64_t split_ns);

/* 规则 ridx 所在块的下标（测试和诊断用），不在 set 里返回 -1 */
int df_acl_chunk_of(const struct df_acl_set *set, uint32_t ridx);
/* 第 i 块的规则数和上次编译的线程 CPU 时间 */
void df_acl_chunk_info(const struct df_acl_set *set, uint32_t i, uint32_t *nrules, uint64_t *build_ns);

struct df_acl_stats {
    uint32_t live_ctx;        /* 存活的 rte_acl 上下文数（本模块创建的） */
    uint32_t live_chunks;
    uint64_t runs;            /* df_acl_batch_run 调用次数 */
    /* 最近一次 df_acl_batch_run */
    uint32_t jobs;            /* 编译的块数（含拆分后重编译的） */
    uint32_t rounds;          /* 拆分轮数 + 1 */
    uint32_t splits;          /* 因超时或失败拆分的块数 */
    uint32_t threads;         /* 实际使用的线程数（含调用线程） */
    uint64_t wall_ns;         /* 编译墙钟时间 */
    uint64_t cpu_ns_max;      /* 单块编译线程 CPU 时间的最大值 */
    uint64_t cpu_ns_sum;
};
void df_acl_get_stats(struct df_acl_stats *st);

uint32_t df_acl_input_len(unsigned kind);
void df_acl_fill(unsigned kind, const struct df_pkt_meta *m, int inner, const uint8_t *pkt,
                 uint8_t *buf);

/*
 * 批量分类，results[i] 为 ridx，0 表示未命中。
 * 多个上下文时按 meta（规则所属用户的元数据数组）里的优先级取最优。
 */
void df_acl_classify(const struct df_acl_set *set, const uint8_t **data, uint32_t *results,
                     uint32_t n, const struct df_rule_meta *meta);

#endif /* DF_ACL_H */
