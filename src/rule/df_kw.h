/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * 关键字多模式匹配。后端：Hyperscan（x86）/ Vectorscan（ARM）或内置匹配器。
 * 每个模式是定长字节串加逐字节掩码，满足 (pkt & mask) == (val & mask) 即匹配，
 * 并带偏移约束（固定 / 窗口 / 不限）。同一模式在一次扫描中最多报告一次。
 */
#ifndef DF_KW_H
#define DF_KW_H

#include <stdint.h>

#include "common/df_util.h"

struct df_kw_pat {
    uint32_t       id;
    uint8_t        base;      /* 扫描缓冲区编号，0..DF_KW_NBUF-1 */
    uint8_t        mode;      /* DF_KM_* */
    uint16_t       len;
    uint16_t       off_lo, off_hi;   /* 匹配起点区间（FIXED 只用 off_lo） */
    const uint8_t *val;
    const uint8_t *mask;
    const void    *opaque;   /* 原样传给命中回调 */
};

#define DF_KW_NBUF 4

enum df_kw_engine { DF_KWE_AUTO = 0, DF_KWE_BUILTIN, DF_KWE_HYPERSCAN };

struct df_kw_db;

/* 返回非 0 停止扫描 */
typedef int (*df_kw_hit_fn)(uint32_t id, const void *opaque, void *ctx);

int  df_kw_hs_available(void);
const char *df_kw_engine_name(const struct df_kw_db *db);

/* nthreads：并发扫描的线程数（每线程一份 scratch） */
struct df_kw_db *df_kw_build(const struct df_kw_pat *pats, uint32_t n, unsigned nthreads,
                             int engine, struct df_err *e);
void df_kw_free(struct df_kw_db *db);

uint8_t  df_kw_bufs(const struct df_kw_db *db);              /* 有模式的缓冲区位图 */
uint32_t df_kw_limit(const struct df_kw_db *db, unsigned buf);  /* 只需扫描的前缀长度 */
uint32_t df_kw_count(const struct df_kw_db *db);

int df_kw_scan(const struct df_kw_db *db, unsigned thread, unsigned buf,
               const uint8_t *data, uint32_t len, df_kw_hit_fn fn, void *ctx);

/* 生成等价的 Hyperscan 正则（测试用），返回长度 */
int df_kw_to_regex(const struct df_kw_pat *p, char *out, int outlen);

#endif /* DF_KW_H */
