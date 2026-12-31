/* SPDX-License-Identifier: BSD-3-Clause */
/* 输出报文处理：隧道剥离、截断、标注、同会话目的 MAC、自定义封装。 */
#ifndef DF_ACTION_H
#define DF_ACTION_H

#include <stdint.h>

#include "rule/df_rule.h"

struct rte_mbuf;

struct df_out_ctx {
    uint8_t  dev_id, slot_id;
    uint16_t in_port;
    uint32_t rule_id;
    uint8_t  user;
    uint8_t  inner;          /* 匹配层 */
    uint16_t orig_len;
    uint32_t sess_hash;
    uint32_t ts_sec;
    const uint8_t *oui;
};

/*
 * 按动作改写报文（原地），pm 是原始报文的解析结果。
 * 返回 0 成功，-1 表示无法处理（空间不足等），调用方应丢弃。
 */
int df_act_apply(struct rte_mbuf *m, const struct df_pkt_meta *pm, const struct df_action *a,
                 const struct df_encap *encap, const struct df_out_ctx *c);

/* 只做剥离，返回从报文头部去掉的字节数（测试用） */
int df_act_strip(struct rte_mbuf *m, const struct df_pkt_meta *pm, uint8_t strip, int32_t *shift);

#endif /* DF_ACTION_H */
