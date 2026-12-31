/* SPDX-License-Identifier: BSD-3-Clause */
/* 测试用报文构造器：按层追加头部，最后由 pb_finish() 回填各层长度字段。 */
#ifndef PKTBUILD_H
#define PKTBUILD_H

#include <stdint.h>
#include <string.h>

#define PB_MAX 4096
#define PB_MAX_FIX 16

enum pb_fix_type { PB_FIX_IPV4, PB_FIX_IPV6, PB_FIX_UDP };

struct pb {
    uint8_t  b[PB_MAX];
    uint32_t n;
    struct { uint8_t type; uint32_t start; } fix[PB_MAX_FIX];
    unsigned nfix;
};

static inline void pb_init(struct pb *p) { memset(p, 0, sizeof(*p)); }

static inline uint8_t *pb_put(struct pb *p, uint32_t len)
{
    uint8_t *r = p->b + p->n;
    memset(r, 0, len);
    p->n += len;
    return r;
}

static inline void wr16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
static inline void wr32(uint8_t *p, uint32_t v)
{
    p[0] = v >> 24; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}

static inline void pb_eth(struct pb *p, uint16_t etype)
{
    uint8_t *h = pb_put(p, 14);
    const uint8_t dmac[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    const uint8_t smac[6] = {0x00, 0x66, 0x77, 0x88, 0x99, 0xaa};
    memcpy(h, dmac, 6);
    memcpy(h + 6, smac, 6);
    wr16(h + 12, etype);
}

/* VLAN 的 TPID 由上一层的以太类型给出，这里写 TCI 和下一层以太类型 */
static inline void pb_vlan(struct pb *p, uint16_t vid, uint16_t etype)
{
    uint8_t *h = pb_put(p, 4);
    wr16(h, vid & 0x0fff);
    wr16(h + 2, etype);
}

static inline void pb_mpls(struct pb *p, uint32_t label, int bos)
{
    uint8_t *h = pb_put(p, 4);
    wr32(h, (label << 12) | (bos ? 0x100 : 0) | 64);
}

static inline void pb_ipv4_ex(struct pb *p, uint8_t proto, uint32_t sip, uint32_t dip,
                              uint16_t frag_field, unsigned opt_words)
{
    uint32_t hl = 20 + opt_words * 4;
    uint8_t *h;

    p->fix[p->nfix].type = PB_FIX_IPV4;
    p->fix[p->nfix++].start = p->n;
    h = pb_put(p, hl);
    h[0] = 0x40 | (uint8_t)(hl / 4);
    wr16(h + 6, frag_field);
    h[8] = 64;
    h[9] = proto;
    wr32(h + 12, sip);
    wr32(h + 16, dip);
}

static inline void pb_ipv4(struct pb *p, uint8_t proto, uint32_t sip, uint32_t dip)
{
    pb_ipv4_ex(p, proto, sip, dip, 0, 0);
}

static inline void pb_ipv6(struct pb *p, uint8_t nh, uint8_t sip_last, uint8_t dip_last)
{
    uint8_t *h;

    p->fix[p->nfix].type = PB_FIX_IPV6;
    p->fix[p->nfix++].start = p->n;
    h = pb_put(p, 40);
    h[0] = 0x60;
    h[6] = nh;
    h[7] = 64;
    h[8] = 0x20; h[9] = 0x01; h[23] = sip_last;     /* 2001::sip_last */
    h[24] = 0x20; h[25] = 0x01; h[39] = dip_last;   /* 2001::dip_last */
}

/* 通用 IPv6 扩展头（HBH/Routing/DestOpt），长度 8*(1+len8) */
static inline void pb_ip6_ext(struct pb *p, uint8_t nh, uint8_t len8)
{
    uint8_t *h = pb_put(p, 8u * (1u + len8));
    h[0] = nh;
    h[1] = len8;
}

static inline void pb_ip6_frag(struct pb *p, uint8_t nh, uint16_t offset8, int mf)
{
    uint8_t *h = pb_put(p, 8);
    h[0] = nh;
    wr16(h + 2, (uint16_t)((offset8 << 3) | (mf ? 1 : 0)));
    wr32(h + 4, 0x12345678);
}

static inline void pb_udp(struct pb *p, uint16_t sport, uint16_t dport)
{
    uint8_t *h;

    p->fix[p->nfix].type = PB_FIX_UDP;
    p->fix[p->nfix++].start = p->n;
    h = pb_put(p, 8);
    wr16(h, sport);
    wr16(h + 2, dport);
}

static inline void pb_tcp(struct pb *p, uint16_t sport, uint16_t dport, uint8_t flags,
                          unsigned opt_words)
{
    uint8_t *h = pb_put(p, 20 + opt_words * 4);
    wr16(h, sport);
    wr16(h + 2, dport);
    h[12] = (uint8_t)((5 + opt_words) << 4);
    h[13] = flags;
}

static inline void pb_sctp(struct pb *p, uint16_t sport, uint16_t dport)
{
    uint8_t *h = pb_put(p, 12);
    wr16(h, sport);
    wr16(h + 2, dport);
}

static inline void pb_icmp(struct pb *p, uint8_t type, uint8_t code)
{
    uint8_t *h = pb_put(p, 8);
    h[0] = type;
    h[1] = code;
}

static inline void pb_gre(struct pb *p, uint16_t flags, uint16_t proto)
{
    unsigned extra = ((flags & 0x8000) ? 4 : 0) + ((flags & 0x2000) ? 4 : 0) +
                     ((flags & 0x1000) ? 4 : 0);
    uint8_t *h = pb_put(p, 4 + extra);
    wr16(h, flags);
    wr16(h + 2, proto);
}

static inline void pb_vxlan(struct pb *p, uint32_t vni)
{
    uint8_t *h = pb_put(p, 8);
    h[0] = 0x08;
    wr32(h + 4, vni << 8);
}

static inline void pb_esp(struct pb *p, uint32_t spi)
{
    uint8_t *h = pb_put(p, 8);
    wr32(h, spi);
}

static inline void pb_ah(struct pb *p, uint8_t nh, uint32_t spi)
{
    uint8_t *h = pb_put(p, 24);      /* 12 字节固定部分 + 12 字节 ICV */
    h[0] = nh;
    h[1] = 24 / 4 - 2;
    wr32(h + 4, spi);
}

static inline void pb_payload(struct pb *p, const char *s)
{
    size_t l = strlen(s);
    memcpy(pb_put(p, (uint32_t)l), s, l);
}

static inline void pb_zeros(struct pb *p, uint32_t n) { pb_put(p, n); }

/* 回填长度字段：每层长度 = 帧尾 - 该层起点 */
static inline void pb_finish(struct pb *p)
{
    for (unsigned i = 0; i < p->nfix; i++) {
        uint32_t s = p->fix[i].start;
        uint32_t l = p->n - s;
        switch (p->fix[i].type) {
        case PB_FIX_IPV4: wr16(p->b + s + 2, (uint16_t)l); break;
        case PB_FIX_IPV6: wr16(p->b + s + 4, (uint16_t)(l - 40)); break;
        case PB_FIX_UDP:  wr16(p->b + s + 4, (uint16_t)l); break;
        }
    }
}

#endif /* PKTBUILD_H */
