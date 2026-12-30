/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef DF_PARSE_H
#define DF_PARSE_H

#include <stddef.h>
#include <stdint.h>

#include "common/df_types.h"

#define DF_MAX_HDR        16   /* 头部栈最大层数 */
#define DF_MAX_VLAN       3    /* 单个二层段内最多 VLAN 层数 */
#define DF_MAX_MPLS       4    /* 单个 MPLS 栈最多标签数 */
#define DF_MAX_IP6_EXT    8    /* IPv6 扩展头最多个数 */
#define DF_MAX_TUNNEL     4    /* 隧道嵌套最大层数 */
#define DF_MAX_VXLAN_PORT 4
#define DF_IDX_NONE       0xff

enum df_hdr_type {
    DF_HDR_ETH = 1,
    DF_HDR_VLAN,
    DF_HDR_MPLS,
    DF_HDR_PW_CW,      /* MPLS 伪线控制字 */
    DF_HDR_IPV4,
    DF_HDR_IPV6,
    DF_HDR_GRE,
    DF_HDR_VXLAN,
    DF_HDR_UDP,
    DF_HDR_TCP,
    DF_HDR_SCTP,
    DF_HDR_ICMP,
    DF_HDR_ICMP6,
    DF_HDR_ESP,
    DF_HDR_AH,
};

/* df_hdr.flags */
#define DF_HF_TUNNEL_OUTER 0x01  /* 该层之后还有被它承载的隧道内层 */

struct df_hdr {
    uint8_t  type;     /* enum df_hdr_type */
    uint8_t  flags;
    uint16_t off;      /* 相对报文起点的偏移 */
    uint16_t len;      /* 本层头部长度 */
};

enum df_anomaly {
    DF_ANOM_NONE = 0,
    DF_ANOM_TRUNC,          /* 报文长度不足一个完整头部 */
    DF_ANOM_BAD_VER,        /* IP 版本号错误 */
    DF_ANOM_BAD_HLEN,       /* 头部长度字段非法 */
    DF_ANOM_BAD_LEN,        /* 总长度字段超出报文实际长度 */
    DF_ANOM_VLAN_DEPTH,     /* VLAN 层数超限 */
    DF_ANOM_MPLS_DEPTH,     /* MPLS 标签数超限 */
    DF_ANOM_IP6_EXT_DEPTH,  /* IPv6 扩展头个数超限 */
    DF_ANOM_TUNNEL_DEPTH,   /* 隧道嵌套超限 */
    DF_ANOM_HDR_OVERFLOW,   /* 头部栈溢出 */
    DF_ANOM_UNSUPPORTED,    /* 不支持的格式（GRE 路由位、IPv6 jumbo 等） */
};

/* df_pkt_meta.frag */
#define DF_FRAG_IS_FRAG 0x01
#define DF_FRAG_FIRST   0x02

struct df_parse_cfg {
    uint16_t vxlan_port[DF_MAX_VXLAN_PORT]; /* 主机字节序，0 表示未用 */
    uint8_t  n_vxlan_port;
};

struct df_pkt_meta {
    struct df_hdr hdr[DF_MAX_HDR];
    uint8_t  nhdr;

    /* hdr[] 下标，DF_IDX_NONE 表示无 */
    uint8_t  outer_l3, outer_l4;
    uint8_t  inner_l3, inner_l4;

    uint8_t  tunnel_depth;
    uint8_t  anomaly;        /* enum df_anomaly */
    uint8_t  frag;           /* 最内层 IP 的分片标志 */
    uint8_t  tcp_flags;      /* 最内层 TCP 的标志位 */

    uint16_t l2_proto;       /* 最外层二层段去掉 VLAN 后的以太类型 */
    uint8_t  nvlan;          /* 全报文 VLAN 总数（vlan_id 只记前 3 个） */
    uint8_t  nmpls;          /* 全报文 MPLS 标签总数（mpls_label 只记前 4 个） */
    uint16_t vlan_id[DF_MAX_VLAN];
    uint32_t mpls_label[DF_MAX_MPLS];

    uint32_t spi;            /* ESP/AH 的 SPI，主机字节序 */
    uint32_t frag_id;        /* 最内层 IP 分片标识（IPv4 ID 或 IPv6 Fragment Identification） */

    uint16_t outer_l3_end;   /* 第一个 L3 数据报的结尾（按 IP 长度字段） */
    uint16_t inner_l3_end;   /* 最后一个 L3 数据报的结尾 */

    uint16_t payload_off;    /* 最内层载荷起点 */
    uint16_t payload_len;    /* 按 IP 长度字段修正，不含以太网填充 */

    struct df_key5 key_outer;  /* 第一个 L3 及紧随它的 L4 */
    struct df_key5 key_inner;  /* 最后一个 L3 及紧随它的 L4 */
};

/*
 * 解析一个以太网帧。
 * 返回 0 表示解析完成；返回非 0 时与 m->anomaly 相同，m 中已解析出的部分仍然有效。
 * 函数只读取 pkt[0, len)，不会越界。
 */
int df_parse(const uint8_t *pkt, uint16_t len, const struct df_parse_cfg *cfg,
             struct df_pkt_meta *m);

/* 返回指定类型的第 n 个头部（从 0 开始），不存在时返回 NULL。 */
const struct df_hdr *df_parse_find(const struct df_pkt_meta *m, uint8_t type,
                                   unsigned n);

const char *df_anomaly_str(uint8_t anomaly);

#endif /* DF_PARSE_H */
