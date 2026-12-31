/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * 多类型组合规则：最多 4 个"或"分支，每个分支是若干条件的"与"，每个条件可取"非"。
 * 关键字/HOST/SNI/URL 条件作为原子由对应引擎报告命中；带掩码五元组和报文特征条件直接检查。
 * 每个分支至少要有一个肯定的原子条件作为触发条件（否则每个报文都要求值）。
 */
#ifndef DF_COMBO_H
#define DF_COMBO_H

#include <stdint.h>

#include "rule/df_rule.h"

struct df_combo_in {
    uint32_t              ridx;
    const struct df_combo_spec *spec;   /* 原子 ridx 已填好 */
};

struct df_combo_db;

typedef void (*df_combo_fn)(uint32_t ridx, void *ctx);

struct df_combo_db *df_combo_build(const struct df_combo_in *in, uint32_t n, struct df_err *e);
void df_combo_free(struct df_combo_db *db);
uint32_t df_combo_count(const struct df_combo_db *db);

/* atoms：本报文命中的原子 ridx（含流上记录的 HOST/SNI/URL 原子） */
void df_combo_eval(const struct df_combo_db *db, const uint32_t *atoms, unsigned natoms,
                   const struct df_pkt_meta *m, int inner, const uint8_t *pkt,
                   df_combo_fn fn, void *ctx);

#endif /* DF_COMBO_H */
