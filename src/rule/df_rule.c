/* SPDX-License-Identifier: BSD-3-Clause */
#include <string.h>

#include "rule/df_rule.h"

const struct df_key5 *df_match_key(const struct df_pkt_meta *m, int inner)
{
    return inner ? &m->key_inner : &m->key_outer;
}

void df_match_payload(const struct df_pkt_meta *m, int inner, uint16_t *off, uint16_t *len)
{
    uint8_t l3, l4;
    uint32_t o, end;

    if (inner || m->tunnel_depth == 0 || m->outer_l3 == DF_IDX_NONE) {
        *off = m->payload_off;
        *len = m->payload_len;
        return;
    }
    l3 = m->outer_l3;
    l4 = m->outer_l4;
    if (l4 != DF_IDX_NONE)
        o = (uint32_t)m->hdr[l4].off + m->hdr[l4].len;
    else
        o = (uint32_t)m->hdr[l3].off + m->hdr[l3].len;
    end = m->outer_l3_end;
    if (o > end)
        o = end;
    *off = (uint16_t)o;
    *len = (uint16_t)(end - o);
}

uint8_t df_match_tcpf(const struct df_pkt_meta *m, int inner)
{
    uint8_t idx = inner ? m->inner_l4 : m->outer_l4;

    /* 解析器不会在 TCP 之后继续解析隧道，所以外层 TCP 与内层 TCP 是同一个头 */
    return idx != DF_IDX_NONE && m->hdr[idx].type == DF_HDR_TCP ? m->tcp_flags : 0;
}

uint16_t df_match_l3_off(const struct df_pkt_meta *m, int inner)
{
    uint8_t idx = inner ? m->inner_l3 : m->outer_l3;
    return idx == DF_IDX_NONE ? UINT16_MAX : m->hdr[idx].off;
}

uint16_t df_match_l4_off(const struct df_pkt_meta *m, int inner)
{
    uint8_t idx = inner ? m->inner_l4 : m->outer_l4;
    return idx == DF_IDX_NONE ? UINT16_MAX : m->hdr[idx].off;
}

static int bytes_match(const uint8_t *v, const uint8_t *rv, const uint8_t *mask, unsigned n)
{
    for (unsigned i = 0; i < n; i++)
        if ((v[i] & mask[i]) != (rv[i] & mask[i]))
            return 0;
    return 1;
}

static int tuple_match(const struct df_mask_spec *r, const struct df_key5 *k, int swap)
{
    unsigned alen = k->family == DF_AF_V6 ? 16 : 4;
    const uint8_t *sip = swap ? k->dip : k->sip;
    const uint8_t *dip = swap ? k->sip : k->dip;
    uint16_t sport = swap ? k->dport : k->sport;
    uint16_t dport = swap ? k->sport : k->dport;

    /* 没有 L3 的报文只能命中不含 IP/协议/端口条件的规则 */
    if (k->family == DF_AF_NONE)
        return r->family == 0 && r->proto_mask == 0 && r->sport_lo == 0 && r->sport_hi == 0xffff &&
               r->dport_lo == 0 && r->dport_hi == 0xffff;
    if (r->family != 0) {
        if (r->family != k->family)
            return 0;
        if (!bytes_match(sip, r->sip, r->sip_mask, alen) ||
            !bytes_match(dip, r->dip, r->dip_mask, alen))
            return 0;
    }
    if ((k->proto & r->proto_mask) != (r->proto & r->proto_mask))
        return 0;
    if (sport < r->sport_lo || sport > r->sport_hi)
        return 0;
    if (dport < r->dport_lo || dport > r->dport_hi)
        return 0;
    return 1;
}

int df_mask_match(const struct df_mask_spec *r, const struct df_pkt_meta *m,
                  int inner, const uint8_t *pkt)
{
    const struct df_key5 *k = df_match_key(m, inner);

    if (!tuple_match(r, k, 0) && !(r->bidir && tuple_match(r, k, 1)))
        return 0;
    if (!r->wide)
        return 1;

    /* 二层字段取最外层以太网头 */
    if (m->nhdr == 0 || m->hdr[0].type != DF_HDR_ETH)
        return 0;
    if (!bytes_match(pkt + 6, r->smac, r->smac_mask, 6) ||
        !bytes_match(pkt, r->dmac, r->dmac_mask, 6))
        return 0;
    {
        uint16_t vlan = m->nvlan ? m->vlan_id[0] : 0;
        if (vlan < r->vlan_lo || vlan > r->vlan_hi)
            return 0;
    }
    if ((m->l2_proto & r->etype_mask) != (r->etype & r->etype_mask))
        return 0;
    /* 载荷长度与 TCP 标志使用与 key 相同的匹配层 */
    {
        uint16_t off, len;

        df_match_payload(m, inner, &off, &len);
        if (len < r->plen_lo || len > r->plen_hi)
            return 0;
        if ((df_match_tcpf(m, inner) & r->tcpf_mask) != (r->tcpf & r->tcpf_mask))
            return 0;
    }
    return 1;
}
