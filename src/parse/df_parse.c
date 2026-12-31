/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * 协议解析器：以太网 / VLAN / MPLS / IPv4 / IPv6 / GRE / IP-in-IP / VXLAN /
 * TCP / UDP / SCTP / ICMP / ICMPv6 / ESP / AH。
 *
 * 不变式：c->off <= c->end <= len。每次读取前都检查 c->end - c->off，
 * 所以任何输入都不会越界读取。
 */
#include <string.h>

#include "parse/df_parse.h"

#define ETH_HLEN       14
#define ETYPE_IPV4     0x0800
#define ETYPE_IPV6     0x86DD
#define ETYPE_VLAN     0x8100
#define ETYPE_QINQ     0x88A8
#define ETYPE_QINQ_OLD 0x9100
#define ETYPE_MPLS_UC  0x8847
#define ETYPE_MPLS_MC  0x8848
#define ETYPE_TEB      0x6558  /* GRE 承载以太网 */

#define IPPROTO_V_HOPOPT   0
#define IPPROTO_V_ICMP     1
#define IPPROTO_V_IPIP     4
#define IPPROTO_V_TCP      6
#define IPPROTO_V_UDP      17
#define IPPROTO_V_IPV6     41
#define IPPROTO_V_ROUTING  43
#define IPPROTO_V_FRAGMENT 44
#define IPPROTO_V_GRE      47
#define IPPROTO_V_ESP      50
#define IPPROTO_V_AH       51
#define IPPROTO_V_ICMPV6   58
#define IPPROTO_V_DSTOPTS  60
#define IPPROTO_V_SCTP     132

#define GRE_F_CSUM    0x8000
#define GRE_F_ROUTING 0x4000
#define GRE_F_KEY     0x2000
#define GRE_F_SEQ     0x1000
#define GRE_VER_MASK  0x0007

#define VXLAN_F_VNI   0x08

enum st {
    ST_ETH,
    ST_ETYPE,
    ST_VLAN,
    ST_MPLS,
    ST_IPV4,
    ST_IPV6,
    ST_IPPROTO,
    ST_DONE,
};

struct ctx {
    const uint8_t             *p;
    uint32_t                   off;
    uint32_t                   end;
    const struct df_parse_cfg *cfg;
    struct df_pkt_meta        *m;
    uint16_t                   etype;
    uint8_t                    proto;
    uint8_t                    seg_vlan;   /* 当前二层段的 VLAN 层数 */
    uint8_t                    seg_mpls;   /* 当前 MPLS 栈的标签数 */
    uint8_t                    n_l3;
    uint8_t                    l2_proto_set;
};

static inline uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static inline uint32_t rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static inline uint32_t remain(const struct ctx *c)
{
    return c->end - c->off;
}

static enum st fail(struct ctx *c, enum df_anomaly a)
{
    c->m->anomaly = (uint8_t)a;
    return ST_DONE;
}

/* 压入一层头部，返回下标；头部栈满时返回 -1 并置异常。 */
static int push(struct ctx *c, uint8_t type, uint32_t hlen)
{
    struct df_pkt_meta *m = c->m;

    if (m->nhdr >= DF_MAX_HDR) {
        m->anomaly = DF_ANOM_HDR_OVERFLOW;
        return -1;
    }
    m->hdr[m->nhdr].type = type;
    m->hdr[m->nhdr].flags = 0;
    m->hdr[m->nhdr].off = (uint16_t)c->off;
    m->hdr[m->nhdr].len = (uint16_t)hlen;
    return m->nhdr++;
}

/* 载荷始终指向最后一个已解析头部之后。 */
static void set_payload(struct ctx *c)
{
    c->m->payload_off = (uint16_t)c->off;
    c->m->payload_len = (uint16_t)(c->end - c->off);
}

static void set_l2_proto(struct ctx *c, uint16_t etype)
{
    if (!c->l2_proto_set) {
        c->m->l2_proto = etype;
        c->l2_proto_set = 1;
    }
}

static int tunnel_enter(struct ctx *c, int hdr_idx)
{
    if (++c->m->tunnel_depth > DF_MAX_TUNNEL) {
        c->m->anomaly = DF_ANOM_TUNNEL_DEPTH;
        return -1;
    }
    c->m->hdr[hdr_idx].flags |= DF_HF_TUNNEL_OUTER;
    return 0;
}

static void l3_enter(struct ctx *c, int idx, uint8_t family,
                     const uint8_t *sip, const uint8_t *dip, size_t alen)
{
    struct df_pkt_meta *m = c->m;
    struct df_key5 *k = &m->key_inner;

    memset(k, 0, sizeof(*k));
    k->family = family;
    memcpy(k->sip, sip, alen);
    memcpy(k->dip, dip, alen);

    c->n_l3++;
    m->inner_l3 = (uint8_t)idx;
    m->inner_l3_end = (uint16_t)c->end;
    m->inner_l4 = DF_IDX_NONE;
    m->frag = 0;
    if (c->n_l3 == 1) {
        m->outer_l3 = (uint8_t)idx;
        m->outer_l3_end = (uint16_t)c->end;
        m->key_outer = *k;
    }
}

static void set_proto(struct ctx *c, uint8_t proto)
{
    c->m->key_inner.proto = proto;
    if (c->n_l3 == 1)
        c->m->key_outer.proto = proto;
}

static void l4_enter(struct ctx *c, int idx, uint16_t sport, uint16_t dport)
{
    struct df_pkt_meta *m = c->m;

    m->inner_l4 = (uint8_t)idx;
    m->key_inner.sport = sport;
    m->key_inner.dport = dport;
    if (c->n_l3 == 1) {
        m->outer_l4 = (uint8_t)idx;
        m->key_outer.sport = sport;
        m->key_outer.dport = dport;
    }
}

static int is_vxlan_port(const struct df_parse_cfg *cfg, uint16_t port)
{
    if (cfg == NULL)
        return port == 4789;
    for (unsigned i = 0; i < cfg->n_vxlan_port && i < DF_MAX_VXLAN_PORT; i++)
        if (cfg->vxlan_port[i] == port)
            return 1;
    return 0;
}

static enum st st_eth(struct ctx *c)
{
    if (remain(c) < ETH_HLEN)
        return fail(c, DF_ANOM_TRUNC);
    if (push(c, DF_HDR_ETH, ETH_HLEN) < 0)
        return ST_DONE;
    c->etype = rd16(c->p + c->off + 12);
    c->off += ETH_HLEN;
    c->seg_vlan = 0;
    set_payload(c);
    return ST_ETYPE;
}

static enum st st_etype(struct ctx *c)
{
    switch (c->etype) {
    case ETYPE_VLAN:
    case ETYPE_QINQ:
    case ETYPE_QINQ_OLD:
        return ST_VLAN;
    case ETYPE_MPLS_UC:
    case ETYPE_MPLS_MC:
        set_l2_proto(c, c->etype);
        c->seg_mpls = 0;
        return ST_MPLS;
    case ETYPE_IPV4:
        set_l2_proto(c, c->etype);
        return ST_IPV4;
    case ETYPE_IPV6:
        set_l2_proto(c, c->etype);
        return ST_IPV6;
    default:
        set_l2_proto(c, c->etype);
        return ST_DONE;
    }
}

static enum st st_vlan(struct ctx *c)
{
    struct df_pkt_meta *m = c->m;
    uint16_t tci;

    if (++c->seg_vlan > DF_MAX_VLAN)
        return fail(c, DF_ANOM_VLAN_DEPTH);
    if (remain(c) < 4)
        return fail(c, DF_ANOM_TRUNC);
    if (push(c, DF_HDR_VLAN, 4) < 0)
        return ST_DONE;
    tci = rd16(c->p + c->off);
    if (m->nvlan < DF_MAX_VLAN)
        m->vlan_id[m->nvlan] = tci & 0x0fff;
    if (m->nvlan < UINT8_MAX)
        m->nvlan++;
    c->etype = rd16(c->p + c->off + 2);
    c->off += 4;
    set_payload(c);
    return ST_ETYPE;
}

static enum st st_mpls(struct ctx *c)
{
    struct df_pkt_meta *m = c->m;
    uint32_t v;

    if (++c->seg_mpls > DF_MAX_MPLS)
        return fail(c, DF_ANOM_MPLS_DEPTH);
    if (remain(c) < 4)
        return fail(c, DF_ANOM_TRUNC);
    if (push(c, DF_HDR_MPLS, 4) < 0)
        return ST_DONE;
    v = rd32(c->p + c->off);
    if (m->nmpls < DF_MAX_MPLS)
        m->mpls_label[m->nmpls] = v >> 12;
    if (m->nmpls < UINT8_MAX)
        m->nmpls++;
    c->off += 4;
    set_payload(c);

    if (!(v & 0x100))         /* 不是栈底，继续下一个标签 */
        return ST_MPLS;
    if (remain(c) == 0)
        return ST_DONE;

    /* 栈底之后按首个 nibble 判断承载类型 */
    switch (c->p[c->off] >> 4) {
    case 4:
        return ST_IPV4;
    case 6:
        return ST_IPV6;
    case 0:                   /* 伪线控制字，后接以太网 */
        if (remain(c) < 4)
            return fail(c, DF_ANOM_TRUNC);
        if (push(c, DF_HDR_PW_CW, 4) < 0)
            return ST_DONE;
        c->off += 4;
        set_payload(c);
        return ST_ETH;
    default:                  /* 无控制字的以太网伪线 */
        return ST_ETH;
    }
}

static enum st st_ipv4(struct ctx *c)
{
    const uint8_t *h = c->p + c->off;
    uint32_t ihl, tot;
    uint16_t fo;
    int idx;

    if (remain(c) < 20)
        return fail(c, DF_ANOM_TRUNC);
    if ((h[0] >> 4) != 4)
        return fail(c, DF_ANOM_BAD_VER);
    ihl = (uint32_t)(h[0] & 0x0f) * 4;
    if (ihl < 20)
        return fail(c, DF_ANOM_BAD_HLEN);
    if (ihl > remain(c))
        return fail(c, DF_ANOM_TRUNC);
    tot = rd16(h + 2);
    if (tot < ihl || tot > remain(c))
        return fail(c, DF_ANOM_BAD_LEN);

    idx = push(c, DF_HDR_IPV4, ihl);
    if (idx < 0)
        return ST_DONE;
    c->end = c->off + tot;    /* 去掉以太网填充 */
    l3_enter(c, idx, DF_AF_V4, h + 12, h + 16, 4);

    fo = rd16(h + 6);
    if (fo & 0x3fff) {        /* MF 或分片偏移非 0 */
        c->m->frag = DF_FRAG_IS_FRAG | ((fo & 0x1fff) == 0 ? DF_FRAG_FIRST : 0);
        c->m->frag_id = rd16(h + 4);
    }

    c->proto = h[9];
    c->off += ihl;
    set_payload(c);

    if (fo & 0x1fff) {        /* 非首片：没有 L4 头 */
        set_proto(c, c->proto);
        return ST_DONE;
    }
    return ST_IPPROTO;
}

static enum st st_ipv6(struct ctx *c)
{
    const uint8_t *h = c->p + c->off;
    uint32_t start = c->off, plen;
    unsigned next = 0;
    uint8_t nh;
    int idx;

    if (remain(c) < 40)
        return fail(c, DF_ANOM_TRUNC);
    if ((h[0] >> 4) != 6)
        return fail(c, DF_ANOM_BAD_VER);
    plen = rd16(h + 4);
    if (plen == 0 && h[6] == IPPROTO_V_HOPOPT)  /* jumbogram */
        return fail(c, DF_ANOM_UNSUPPORTED);
    if (40 + plen > remain(c))
        return fail(c, DF_ANOM_BAD_LEN);

    idx = push(c, DF_HDR_IPV6, 40);
    if (idx < 0)
        return ST_DONE;
    c->end = c->off + 40 + plen;
    l3_enter(c, idx, DF_AF_V6, h + 8, h + 24, 16);
    nh = h[6];
    c->off += 40;

    for (;;) {
        const uint8_t *e = c->p + c->off;
        uint32_t elen;

        if (nh != IPPROTO_V_HOPOPT && nh != IPPROTO_V_ROUTING &&
            nh != IPPROTO_V_DSTOPTS && nh != IPPROTO_V_FRAGMENT)
            break;
        if (++next > DF_MAX_IP6_EXT)
            return fail(c, DF_ANOM_IP6_EXT_DEPTH);

        if (nh == IPPROTO_V_FRAGMENT) {
            uint16_t fo;

            if (remain(c) < 8)
                return fail(c, DF_ANOM_TRUNC);
            fo = rd16(e + 2);
            c->m->frag = DF_FRAG_IS_FRAG | ((fo >> 3) == 0 ? DF_FRAG_FIRST : 0);
            c->m->frag_id = rd32(e + 4);
            nh = e[0];
            c->off += 8;
            if (fo >> 3) {    /* 非首片 */
                c->m->hdr[idx].len = (uint16_t)(c->off - start);
                set_payload(c);
                set_proto(c, nh);
                return ST_DONE;
            }
            continue;
        }

        if (remain(c) < 2)
            return fail(c, DF_ANOM_TRUNC);
        elen = ((uint32_t)e[1] + 1) * 8;
        if (elen > remain(c))
            return fail(c, DF_ANOM_TRUNC);
        nh = e[0];
        c->off += elen;
    }

    c->m->hdr[idx].len = (uint16_t)(c->off - start);  /* 含扩展头 */
    c->proto = nh;
    set_payload(c);
    return ST_IPPROTO;
}

static enum st l4_tcp(struct ctx *c)
{
    const uint8_t *h = c->p + c->off;
    uint32_t doff;
    int idx;

    if (remain(c) < 20)
        return fail(c, DF_ANOM_TRUNC);
    doff = (uint32_t)(h[12] >> 4) * 4;
    if (doff < 20)
        return fail(c, DF_ANOM_BAD_HLEN);
    if (doff > remain(c))
        return fail(c, DF_ANOM_TRUNC);
    idx = push(c, DF_HDR_TCP, doff);
    if (idx < 0)
        return ST_DONE;
    l4_enter(c, idx, rd16(h), rd16(h + 2));
    c->m->tcp_flags = h[13];
    c->off += doff;
    set_payload(c);
    return ST_DONE;
}

static enum st l4_udp(struct ctx *c)
{
    const uint8_t *h = c->p + c->off;
    uint16_t dport;
    int idx;

    if (remain(c) < 8)
        return fail(c, DF_ANOM_TRUNC);
    idx = push(c, DF_HDR_UDP, 8);
    if (idx < 0)
        return ST_DONE;
    dport = rd16(h + 2);
    l4_enter(c, idx, rd16(h), dport);
    c->off += 8;
    set_payload(c);

    if (is_vxlan_port(c->cfg, dport) && remain(c) >= 8 &&
        (c->p[c->off] & VXLAN_F_VNI)) {
        int vidx = push(c, DF_HDR_VXLAN, 8);

        if (vidx < 0 || tunnel_enter(c, vidx) < 0)
            return ST_DONE;
        c->off += 8;
        set_payload(c);
        return ST_ETH;
    }
    return ST_DONE;
}

static enum st l4_simple(struct ctx *c, uint8_t type, uint32_t hlen,
                         int ports_from_hdr)
{
    const uint8_t *h = c->p + c->off;
    int idx;

    if (remain(c) < hlen)
        return fail(c, DF_ANOM_TRUNC);
    idx = push(c, type, hlen);
    if (idx < 0)
        return ST_DONE;
    if (ports_from_hdr)
        l4_enter(c, idx, rd16(h), rd16(h + 2));
    else                      /* ICMP：type、code 作为端口 */
        l4_enter(c, idx, h[0], h[1]);
    c->off += hlen;
    set_payload(c);
    return ST_DONE;
}

static enum st tun_gre(struct ctx *c)
{
    const uint8_t *h = c->p + c->off;
    uint16_t fl, gp;
    uint32_t hl = 4;
    int idx;

    if (remain(c) < 4)
        return fail(c, DF_ANOM_TRUNC);
    fl = rd16(h);
    if ((fl & GRE_VER_MASK) != 0) {
        /* 增强 GRE（PPTP）：只记录 GRE 头，不再向内解析 */
        if (push(c, DF_HDR_GRE, 4) < 0)
            return ST_DONE;
        c->off += 4;
        set_payload(c);
        return ST_DONE;
    }
    if (fl & GRE_F_ROUTING)
        return fail(c, DF_ANOM_UNSUPPORTED);
    if (fl & GRE_F_CSUM)
        hl += 4;
    if (fl & GRE_F_KEY)
        hl += 4;
    if (fl & GRE_F_SEQ)
        hl += 4;
    if (remain(c) < hl)
        return fail(c, DF_ANOM_TRUNC);
    gp = rd16(h + 2);

    idx = push(c, DF_HDR_GRE, hl);
    if (idx < 0 || tunnel_enter(c, idx) < 0)
        return ST_DONE;
    c->off += hl;
    set_payload(c);

    switch (gp) {
    case ETYPE_TEB:
        return ST_ETH;
    case ETYPE_IPV4:
        return ST_IPV4;
    case ETYPE_IPV6:
        return ST_IPV6;
    case ETYPE_MPLS_UC:
    case ETYPE_MPLS_MC:
        c->seg_mpls = 0;
        return ST_MPLS;
    default:
        return ST_DONE;
    }
}

static enum st st_ipproto(struct ctx *c)
{
    const uint8_t *h = c->p + c->off;

    set_proto(c, c->proto);

    switch (c->proto) {
    case IPPROTO_V_TCP:
        return l4_tcp(c);
    case IPPROTO_V_UDP:
        return l4_udp(c);
    case IPPROTO_V_SCTP:
        return l4_simple(c, DF_HDR_SCTP, 12, 1);
    case IPPROTO_V_ICMP:
        return l4_simple(c, DF_HDR_ICMP, 8, 0);
    case IPPROTO_V_ICMPV6:
        return l4_simple(c, DF_HDR_ICMP6, 8, 0);
    case IPPROTO_V_GRE:
        return tun_gre(c);
    case IPPROTO_V_IPIP:
    case IPPROTO_V_IPV6:
        if (tunnel_enter(c, c->m->inner_l3) < 0)
            return ST_DONE;
        return c->proto == IPPROTO_V_IPIP ? ST_IPV4 : ST_IPV6;
    case IPPROTO_V_ESP:
        if (remain(c) < 8)
            return fail(c, DF_ANOM_TRUNC);
        if (push(c, DF_HDR_ESP, 8) < 0)
            return ST_DONE;
        c->m->spi = rd32(h);
        c->off += 8;
        set_payload(c);
        return ST_DONE;
    case IPPROTO_V_AH: {
        uint32_t hl;

        if (remain(c) < 12)
            return fail(c, DF_ANOM_TRUNC);
        hl = ((uint32_t)h[1] + 2) * 4;
        if (hl > remain(c))
            return fail(c, DF_ANOM_TRUNC);
        if (push(c, DF_HDR_AH, hl) < 0)
            return ST_DONE;
        c->m->spi = rd32(h + 4);
        c->proto = h[0];      /* 五元组协议号取 AH 之后的上层协议 */
        c->off += hl;
        set_payload(c);
        return ST_IPPROTO;
    }
    default:
        return ST_DONE;
    }
}

int df_parse(const uint8_t *pkt, uint16_t len, const struct df_parse_cfg *cfg,
             struct df_pkt_meta *m)
{
    struct ctx c;
    enum st s = ST_ETH;

    memset(m, 0, sizeof(*m));
    m->outer_l3 = m->outer_l4 = DF_IDX_NONE;
    m->inner_l3 = m->inner_l4 = DF_IDX_NONE;

    memset(&c, 0, sizeof(c));
    c.p = pkt;
    c.end = pkt != NULL ? len : 0;
    c.cfg = cfg;
    c.m = m;

    while (s != ST_DONE) {
        switch (s) {
        case ST_ETH:     s = st_eth(&c);     break;
        case ST_ETYPE:   s = st_etype(&c);   break;
        case ST_VLAN:    s = st_vlan(&c);    break;
        case ST_MPLS:    s = st_mpls(&c);    break;
        case ST_IPV4:    s = st_ipv4(&c);    break;
        case ST_IPV6:    s = st_ipv6(&c);    break;
        case ST_IPPROTO: s = st_ipproto(&c); break;
        default:         s = ST_DONE;        break;
        }
    }
    return m->anomaly;
}

const struct df_hdr *df_parse_find(const struct df_pkt_meta *m, uint8_t type,
                                   unsigned n)
{
    for (unsigned i = 0; i < m->nhdr; i++) {
        if (m->hdr[i].type == type) {
            if (n == 0)
                return &m->hdr[i];
            n--;
        }
    }
    return NULL;
}

const char *df_anomaly_str(uint8_t anomaly)
{
    static const char *const names[] = {
        [DF_ANOM_NONE]          = "none",
        [DF_ANOM_TRUNC]         = "truncated",
        [DF_ANOM_BAD_VER]       = "bad-ip-version",
        [DF_ANOM_BAD_HLEN]      = "bad-header-length",
        [DF_ANOM_BAD_LEN]       = "bad-total-length",
        [DF_ANOM_VLAN_DEPTH]    = "vlan-depth",
        [DF_ANOM_MPLS_DEPTH]    = "mpls-depth",
        [DF_ANOM_IP6_EXT_DEPTH] = "ipv6-ext-depth",
        [DF_ANOM_TUNNEL_DEPTH]  = "tunnel-depth",
        [DF_ANOM_HDR_OVERFLOW]  = "header-overflow",
        [DF_ANOM_UNSUPPORTED]   = "unsupported",
    };

    if (anomaly < sizeof(names) / sizeof(names[0]) && names[anomaly] != NULL)
        return names[anomaly];
    return "unknown";
}
