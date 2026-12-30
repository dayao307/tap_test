/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * 带掩码五元组与报文特征规则（rte_acl）。每个用户 5 个上下文：
 *   N4/N6：只含五元组字段，结果可按流缓存；
 *   W4/W6：含二层、载荷长度、TCP 标志字段，每包查找；
 *   L2   ：非 IP 报文使用，只放不含 IP/协议/端口条件的规则。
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

/*
 * 一组规则编译成 1..DF_ACL_MAX_SPLIT 个 rte_acl 上下文：
 * 先按"约束了哪些字段"排序，规则太复杂（超过 rte_acl 的 8 棵 trie）时对半拆分。
 */
#define DF_ACL_MAX_SPLIT 16

struct df_acl_set {
    uint32_t            n;
    uint32_t            nrules;
    struct rte_acl_ctx *ctx[DF_ACL_MAX_SPLIT];
};

struct df_acl_set *df_acl_build(unsigned kind, const char *name, const struct df_acl_in *rules,
                                uint32_t n, size_t max_size, int socket, struct df_err *e);
void df_acl_free(struct df_acl_set *set);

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
