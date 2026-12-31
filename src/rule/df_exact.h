/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * 精确五元组规则表。所有用户共用一张 IPv4 表和一张 IPv6 表：
 * key 为有向五元组，data 指向一个按用户分槽的规则下标数组，一次查找得到全部用户的结果。
 * 读（worker）无锁；写只在控制线程；删除的 key 经 RCU 宽限期后回收。
 */
#ifndef DF_EXACT_H
#define DF_EXACT_H

#include <stdint.h>

#include "rule/df_rule.h"

struct rte_rcu_qsbr;

struct df_xslot {
    uint32_t r[DF_MAX_USER];
};

struct df_exact;

struct df_exact *df_exact_create(const char *name, uint32_t cap4, uint32_t cap6,
                                 struct rte_rcu_qsbr *qs, int socket, struct df_err *e);
void df_exact_free(struct df_exact *x);

/* 设置（ridx != 0）或清除（ridx == 0）某用户在有向五元组 k 上的规则 */
int df_exact_set(struct df_exact *x, const struct df_key5 *k, unsigned user, uint32_t ridx,
                 struct df_err *e);
uint32_t df_exact_get(const struct df_exact *x, const struct df_key5 *k, unsigned user);
void df_exact_counts(const struct df_exact *x, uint32_t *n4, uint32_t *n6);

/* worker 批量查找，n <= 64；out[i] 为 NULL 表示没有规则 */
void df_exact_lookup(const struct df_exact *x, const struct df_key5 *const *keys, unsigned n,
                     const struct df_xslot **out);

#endif /* DF_EXACT_H */
