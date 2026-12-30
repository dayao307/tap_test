/* SPDX-License-Identifier: BSD-3-Clause */
/* HOST / SNI / URL 信息规则匹配结构（只读，整体重建后 RCU 替换）。 */
#ifndef DF_INFO_H
#define DF_INFO_H

#include <stdint.h>

#include "common/df_util.h"

enum df_info_kind { DF_IK_HOST = 0, DF_IK_SNI, DF_IK_URL, DF_IK_N };

struct df_info_in {
    uint32_t    ridx;
    uint8_t     kind;     /* DF_IK_* */
    uint8_t     match;    /* DF_IM_* */
    uint16_t    len;
    const char *pat;      /* HOST/SNI 已规范化 */
};

struct df_info_db;

typedef void (*df_info_fn)(uint32_t ridx, void *ctx);

struct df_info_db *df_info_build(const struct df_info_in *in, uint32_t n, unsigned nthreads,
                                 int kw_engine, struct df_err *e);
void df_info_free(struct df_info_db *db);
uint32_t df_info_count(const struct df_info_db *db, unsigned kind);

/* name 已规范化。依次报告精确匹配和各级后缀通配的命中 */
void df_info_match_name(const struct df_info_db *db, unsigned kind, const char *name, uint16_t len,
                        df_info_fn fn, void *ctx);
void df_info_match_url(const struct df_info_db *db, unsigned thread, const char *url, uint16_t len,
                       df_info_fn fn, void *ctx);

#endif /* DF_INFO_H */
