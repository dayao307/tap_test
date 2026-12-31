/* SPDX-License-Identifier: BSD-3-Clause */
/* NetFlow v5 / v9 / IPFIX 编码与导出。 */
#ifndef DF_NF_H
#define DF_NF_H

#include <stddef.h>
#include <stdint.h>

#include "dp/df_dp.h"

#define DF_NF_MAX_COLLECTORS 4

struct df_nf_enc {
    int      version;          /* 5、9、10（IPFIX） */
    uint32_t source_id;        /* v9 source id / IPFIX observation domain */
    uint32_t seq;              /* v5/v9：报文序号；IPFIX：数据记录序号 */
    uint64_t boot_ms;          /* 导出器启动时间（v5/v9 sysUptime 的基准） */
    uint64_t last_tmpl_ms;
    uint32_t tmpl_interval_ms;
    uint32_t pkts_since_tmpl;
    uint32_t tmpl_every_pkts;
    uint32_t last_count;       /* 最近一次 df_nf_encode 实际编码的数据记录数 */
};

void df_nf_enc_init(struct df_nf_enc *e, int version, uint32_t source_id, uint64_t now_ms);

/*
 * 把 recs 编码成一个导出报文，最多用 cap 字节。
 * 返回报文长度，*used 为编码进去的记录数（v5 跳过 IPv6 记录，也计入 used）。
 */
size_t df_nf_encode(struct df_nf_enc *e, const struct df_flowrec *recs, unsigned n, uint64_t now_ms,
                    uint8_t *out, size_t cap, unsigned *used);

struct df_worker;
struct df_nf_exporter;

struct df_nf_cfg {
    int      version;
    uint32_t source_id;
    uint32_t tmpl_interval;    /* 秒 */
    unsigned ncollectors;
    char     collectors[DF_NF_MAX_COLLECTORS][64];   /* "ip:port" */
};

struct df_nf_exporter *df_nf_start(const struct df_nf_cfg *c, struct df_worker **workers,
                                   unsigned nworkers, struct df_err *e);
void df_nf_stop(struct df_nf_exporter *x);
void df_nf_stats(const struct df_nf_exporter *x, uint64_t *records, uint64_t *packets, uint64_t *errors);

#endif /* DF_NF_H */
