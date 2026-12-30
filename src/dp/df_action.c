/* SPDX-License-Identifier: BSD-3-Clause */
#include <string.h>

#include <rte_mbuf.h>

#include "dp/df_action.h"

#define ETYPE_IPV4 0x0800
#define ETYPE_IPV6 0x86DD

static uint16_t l3_etype(uint8_t t)
{
    return t == DF_HDR_IPV4 ? ETYPE_IPV4 : t == DF_HDR_IPV6 ? ETYPE_IPV6 : 0;
}

static int is_l3(uint8_t t) { return t == DF_HDR_IPV4 || t == DF_HDR_IPV6; }

/*
 * 生成从以太网段 seg 开始的新二层头，确定保留部分的起点 *tail。
 * prefix 最长 12 + 3*4 + 2 = 26 字节。返回前缀长度，-1 表示不处理。
 */
static int build_l2(const uint8_t *d, const struct df_pkt_meta *pm, unsigned seg, uint8_t strip,
                    int force_l3, uint8_t *prefix, uint32_t *tail, int depth)
{
    const struct df_hdr *H = pm->hdr;
    unsigned i = seg + 1, nv = 0, plen = 12;
    uint16_t etype;
    uint8_t vt[3][4];

    if (depth > 4 || seg >= pm->nhdr || H[seg].type != DF_HDR_ETH)
        return -1;
    etype = df_rd16(d + H[seg].off + 12);
    while (i < pm->nhdr && H[i].type == DF_HDR_VLAN && nv < 3) {
        /* TPID 来自上一层的以太类型字段 */
        df_wr16(vt[nv], etype);
        memcpy(vt[nv] + 2, d + H[i].off, 2);
        etype = df_rd16(d + H[i].off + 2);
        nv++;
        i++;
    }
    memcpy(prefix, d + H[seg].off, 12);
    if (!(strip & DF_STRIP_VLAN)) {
        for (unsigned v = 0; v < nv; v++) {
            memcpy(prefix + plen, vt[v], 4);
            plen += 4;
        }
    }

    if (force_l3 >= 0) {
        /* 隧道剥离后直接接内层 L3 */
        etype = l3_etype(H[force_l3].type);
        *tail = H[force_l3].off;
    } else if (i < pm->nhdr && H[i].type == DF_HDR_MPLS && (strip & DF_STRIP_MPLS)) {
        while (i < pm->nhdr && (H[i].type == DF_HDR_MPLS || H[i].type == DF_HDR_PW_CW))
            i++;
        if (i >= pm->nhdr)
            return -1;
        if (H[i].type == DF_HDR_ETH)     /* 以太网伪线：输出内层帧 */
            return build_l2(d, pm, i, strip, -1, prefix, tail, depth + 1);
        if (!is_l3(H[i].type))
            return -1;
        etype = l3_etype(H[i].type);
        *tail = H[i].off;
    } else {
        *tail = i < pm->nhdr ? H[i].off : (uint32_t)H[i - 1].off + H[i - 1].len;
    }
    df_wr16(prefix + plen, etype);
    return (int)plen + 2;
}

int df_act_strip(struct rte_mbuf *m, const struct df_pkt_meta *pm, uint8_t strip, int32_t *shift)
{
    uint8_t *d = rte_pktmbuf_mtod(m, uint8_t *);
    uint8_t prefix[32];
    uint32_t tail = 0;
    int plen, force = -1;
    unsigned seg = 0;

    *shift = 0;
    if (strip == 0 || pm->nhdr == 0 || pm->hdr[0].type != DF_HDR_ETH)
        return 0;
    if ((strip & DF_STRIP_TUNNEL) && pm->tunnel_depth > 0) {
        int t = -1;
        for (unsigned i = 0; i < pm->nhdr; i++)
            if (pm->hdr[i].flags & DF_HF_TUNNEL_OUTER)
                t = (int)i;
        if (t >= 0 && (unsigned)t + 1 < pm->nhdr) {
            unsigned j = (unsigned)t + 1;
            if (pm->hdr[j].type == DF_HDR_ETH) {
                seg = j;
            } else {
                while (j < pm->nhdr && !is_l3(pm->hdr[j].type) && pm->hdr[j].type != DF_HDR_ETH)
                    j++;                       /* 例如 GRE 里的 MPLS */
                if (j < pm->nhdr && pm->hdr[j].type == DF_HDR_ETH)
                    seg = j;
                else if (j < pm->nhdr)
                    force = (int)j;
            }
        }
    }
    plen = build_l2(d, pm, seg, strip, force, prefix, &tail, 0);
    if (plen < 0 || tail > m->data_len || tail < (uint32_t)plen)
        return 0;
    if (tail - (uint32_t)plen == 0 && memcmp(d, prefix, (size_t)plen) == 0)
        return 0;                              /* 没有变化 */
    memmove(d + tail - plen, prefix, (size_t)plen);
    rte_pktmbuf_adj(m, (uint16_t)(tail - (uint32_t)plen));
    *shift = (int32_t)(tail - (uint32_t)plen);
    return 0;
}

static uint16_t ip_csum(const uint8_t *h, unsigned len)
{
    uint32_t s = 0;

    for (unsigned i = 0; i + 1 < len; i += 2)
        s += (uint32_t)(h[i] << 8 | h[i + 1]);
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

/* 截断后修正仍保留在报文里的 IP/UDP 长度字段 */
static void fix_lengths(uint8_t *d, uint32_t len, const struct df_pkt_meta *pm, int32_t shift)
{
    for (unsigned i = 0; i < pm->nhdr; i++) {
        const struct df_hdr *h = &pm->hdr[i];
        int64_t off = (int64_t)h->off - shift;
        uint8_t *p;
        uint32_t rest;

        if (off < 0 || (uint64_t)off + 8 > len)
            continue;
        p = d + off;
        rest = len - (uint32_t)off;
        if (h->type == DF_HDR_IPV4 && (uint64_t)off + 20 <= len) {
            uint16_t ihl = (uint16_t)((p[0] & 0x0f) * 4);
            if (rest < df_rd16(p + 2) && (uint64_t)off + ihl <= len) {
                df_wr16(p + 2, (uint16_t)rest);
                df_wr16(p + 10, 0);
                df_wr16(p + 10, ip_csum(p, ihl));
            }
        } else if (h->type == DF_HDR_IPV6 && (uint64_t)off + 40 <= len) {
            if (rest - 40 < df_rd16(p + 4))
                df_wr16(p + 4, (uint16_t)(rest - 40));
        } else if (h->type == DF_HDR_UDP) {
            if (rest < df_rd16(p + 4)) {
                df_wr16(p + 4, (uint16_t)rest);
                df_wr16(p + 6, 0);   /* IPv4 允许不校验；IPv6 下游通常不校验镜像流量 */
            }
        }
    }
}

static void put_be(uint8_t *p, unsigned width, uint32_t v)
{
    if (width == 1)
        p[0] = (uint8_t)v;
    else if (width == 2)
        df_wr16(p, (uint16_t)v);
    else
        df_wr32(p, v);
}

static int apply_encap(struct rte_mbuf *m, const struct df_encap *t, const struct df_out_ctx *c)
{
    uint8_t *p;
    uint32_t total;

    if (t == NULL || t->len == 0)
        return 0;
    p = (uint8_t *)rte_pktmbuf_prepend(m, t->len);
    if (p == NULL)
        return -1;
    memcpy(p, t->bytes, t->len);
    total = rte_pktmbuf_pkt_len(m);
    for (unsigned i = 0; i < t->nfields; i++) {
        uint32_t v = 0;
        uint8_t off = t->f[i].off, w = t->f[i].width;

        if ((unsigned)off + w > t->len)
            continue;
        switch (t->f[i].field) {
        case DF_EF_DEV: v = c->dev_id; break;
        case DF_EF_SLOT: v = c->slot_id; break;
        case DF_EF_IN_PORT: v = c->in_port; break;
        case DF_EF_RULE_ID: v = c->rule_id; break;
        case DF_EF_USER: v = c->user; break;
        case DF_EF_ORIG_LEN: v = c->orig_len; break;
        case DF_EF_TS_SEC: v = c->ts_sec; break;
        case DF_EF_SESS_HASH: v = c->sess_hash; break;
        case DF_EF_LEN_FROM: v = total > t->f[i].arg ? total - t->f[i].arg : 0; break;
        default: continue;
        }
        put_be(p + off, w, v);
    }
    /* 校验和最后算，覆盖前面写入的长度字段 */
    for (unsigned i = 0; i < t->nfields; i++) {
        uint8_t a = t->f[i].arg;
        if (t->f[i].field != DF_EF_IPV4_CSUM || (unsigned)a + 20 > t->len)
            continue;
        df_wr16(p + a + 10, 0);
        df_wr16(p + a + 10, ip_csum(p + a, (unsigned)(p[a] & 0x0f) * 4));
    }
    return 0;
}

int df_act_apply(struct rte_mbuf *m, const struct df_pkt_meta *pm, const struct df_action *a,
                 const struct df_encap *encap, const struct df_out_ctx *c)
{
    int32_t shift = 0;
    uint32_t len, keep;
    uint8_t *d;

    if (a->strip)
        df_act_strip(m, pm, a->strip, &shift);

    len = rte_pktmbuf_pkt_len(m);
    keep = len;
    if (a->hdr_only) {
        uint8_t l3 = c->inner ? pm->inner_l3 : pm->outer_l3;
        uint8_t l4 = c->inner ? pm->inner_l4 : pm->outer_l4;
        uint8_t idx = a->hdr_only == DF_HDRONLY_L4 && l4 != DF_IDX_NONE ? l4 : l3;

        /* 匹配层被剥离掉时退到最内层 */
        if (idx != DF_IDX_NONE && (int32_t)pm->hdr[idx].off < shift)
            idx = a->hdr_only == DF_HDRONLY_L4 && pm->inner_l4 != DF_IDX_NONE ? pm->inner_l4
                                                                           : pm->inner_l3;
        if (idx != DF_IDX_NONE) {
            int64_t end = (int64_t)pm->hdr[idx].off + pm->hdr[idx].len - shift;
            if (end > 0 && end < keep)
                keep = (uint32_t)end;
        }
    }
    if (a->trunc && a->trunc < keep)
        keep = a->trunc;
    if (keep < len) {
        rte_pktmbuf_trim(m, (uint16_t)(len - keep));
        if (a->flags & DF_AF_FIX_LEN)
            fix_lengths(rte_pktmbuf_mtod(m, uint8_t *), keep, pm, shift);
    }

    d = rte_pktmbuf_mtod(m, uint8_t *);
    if (a->mark == DF_MARK_SMAC && m->data_len >= 14) {
        d[6] = c->dev_id;
        d[7] = c->slot_id;
        df_wr16(d + 8, c->in_port);
        df_wr16(d + 10, (uint16_t)c->rule_id);
    } else if (a->mark == DF_MARK_VLAN && m->data_len >= 14) {
        uint8_t *n = (uint8_t *)rte_pktmbuf_prepend(m, 4);
        if (n == NULL)
            return -1;
        memmove(n, n + 4, 12);
        df_wr16(n + 12, 0x8100);
        df_wr16(n + 14, (uint16_t)(c->rule_id & 0x0fff));
        d = n;
    }
    if ((a->flags & DF_AF_SESS_DMAC) && m->data_len >= 14) {
        memcpy(d, c->oui, 3);
        d[3] = (uint8_t)(c->sess_hash >> 16);
        d[4] = (uint8_t)(c->sess_hash >> 8);
        d[5] = (uint8_t)c->sess_hash;
    }
    if (a->encap)
        return apply_encap(m, encap, c);
    return 0;
}
