/* SPDX-License-Identifier: BSD-3-Clause */
#include <stdlib.h>
#include <string.h>

#include "parse/df_parse.h"
#include "pktbuild.h"
#include "test_main.h"

int t_fail;
int t_checks;

#define IP(a, b, c, d) (((uint32_t)(a) << 24) | ((b) << 16) | ((c) << 8) | (d))

static uint32_t key_v4(const uint8_t *a)
{
    return ((uint32_t)a[0] << 24) | (a[1] << 16) | (a[2] << 8) | a[3];
}

static struct df_pkt_meta M;

static int parse(struct pb *p)
{
    return df_parse(p->b, (uint16_t)p->n, NULL, &M);
}

static void test_ipv4_tcp(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 6, IP(10, 0, 0, 1), IP(10, 0, 0, 2));
    pb_tcp(&p, 1234, 80, 0x18, 3);
    pb_payload(&p, "GET / HTTP/1.1\r\n");
    pb_finish(&p);

    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.nhdr, 3);
    CHECK_EQ(M.l2_proto, 0x0800);
    CHECK_EQ(M.key_outer.family, DF_AF_V4);
    CHECK_EQ(M.key_outer.proto, 6);
    CHECK_EQ(key_v4(M.key_outer.sip), IP(10, 0, 0, 1));
    CHECK_EQ(key_v4(M.key_outer.dip), IP(10, 0, 0, 2));
    CHECK_EQ(M.key_outer.sport, 1234);
    CHECK_EQ(M.key_outer.dport, 80);
    CHECK(memcmp(&M.key_outer, &M.key_inner, sizeof(M.key_outer)) == 0);
    CHECK_EQ(M.outer_l3, 1);
    CHECK_EQ(M.outer_l4, 2);
    CHECK_EQ(M.inner_l3, 1);
    CHECK_EQ(M.tcp_flags, 0x18);
    CHECK_EQ(M.payload_off, 14 + 20 + 32);
    CHECK_EQ(M.payload_len, 16);
    CHECK_EQ(M.tunnel_depth, 0);
}

static void test_tcp_zero_payload_and_eth_padding(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 6, IP(1, 1, 1, 1), IP(2, 2, 2, 2));
    pb_tcp(&p, 5000, 443, 0x10, 0);   /* 纯 ACK */
    pb_finish(&p);
    pb_zeros(&p, 6);                  /* 以太网最小帧填充 */

    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(p.n, 60);
    CHECK_EQ(M.payload_len, 0);       /* 填充不算载荷 */
    CHECK_EQ(M.tcp_flags, 0x10);
}

static void test_vlan3(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x88A8);
    pb_vlan(&p, 100, 0x8100);
    pb_vlan(&p, 200, 0x8100);
    pb_vlan(&p, 300, 0x0800);
    pb_ipv4(&p, 17, IP(10, 1, 1, 1), IP(10, 1, 1, 2));
    pb_udp(&p, 53, 53);
    pb_payload(&p, "dns");
    pb_finish(&p);

    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.nvlan, 3);
    CHECK_EQ(M.vlan_id[0], 100);
    CHECK_EQ(M.vlan_id[1], 200);
    CHECK_EQ(M.vlan_id[2], 300);
    CHECK_EQ(M.l2_proto, 0x0800);
    CHECK_EQ(M.key_inner.proto, 17);
    CHECK_EQ(M.key_inner.dport, 53);
    CHECK_EQ(M.payload_len, 3);
}

static void test_vlan4_anomaly(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x8100);
    pb_vlan(&p, 1, 0x8100);
    pb_vlan(&p, 2, 0x8100);
    pb_vlan(&p, 3, 0x8100);
    pb_vlan(&p, 4, 0x0800);
    pb_ipv4(&p, 17, 1, 2);
    pb_udp(&p, 1, 2);
    pb_finish(&p);

    CHECK_EQ(parse(&p), DF_ANOM_VLAN_DEPTH);
    CHECK_EQ(M.nvlan, 3);
    CHECK_EQ(M.inner_l3, DF_IDX_NONE);
}

static void test_mpls4_ipv4(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x8847);
    pb_mpls(&p, 1001, 0);
    pb_mpls(&p, 1002, 0);
    pb_mpls(&p, 1003, 0);
    pb_mpls(&p, 1004, 1);
    pb_ipv4(&p, 6, IP(172, 16, 0, 1), IP(172, 16, 0, 2));
    pb_tcp(&p, 22, 50000, 0x02, 0);
    pb_finish(&p);

    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.l2_proto, 0x8847);
    CHECK_EQ(M.nmpls, 4);
    CHECK_EQ(M.mpls_label[0], 1001);
    CHECK_EQ(M.mpls_label[3], 1004);
    CHECK_EQ(M.key_inner.sport, 22);
    CHECK_EQ(M.tunnel_depth, 0);
}

static void test_mpls5_anomaly(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x8847);
    for (int i = 0; i < 4; i++)
        pb_mpls(&p, 10 + i, 0);
    pb_mpls(&p, 99, 1);
    pb_ipv4(&p, 6, 1, 2);
    pb_tcp(&p, 1, 2, 0, 0);
    pb_finish(&p);

    CHECK_EQ(parse(&p), DF_ANOM_MPLS_DEPTH);
}

static void test_mpls_pw_cw_eth(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x8847);
    pb_mpls(&p, 500, 1);
    pb_zeros(&p, 4);                  /* 伪线控制字 */
    pb_eth(&p, 0x8100);
    pb_vlan(&p, 42, 0x0800);
    pb_ipv4(&p, 17, IP(192, 168, 1, 1), IP(192, 168, 1, 2));
    pb_udp(&p, 1000, 2000);
    pb_finish(&p);

    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK(df_parse_find(&M, DF_HDR_PW_CW, 0) != NULL);
    CHECK(df_parse_find(&M, DF_HDR_ETH, 1) != NULL);
    CHECK_EQ(M.nvlan, 1);
    CHECK_EQ(M.vlan_id[0], 42);
    CHECK_EQ(M.l2_proto, 0x8847);
    CHECK_EQ(M.key_inner.dport, 2000);
}

static void test_ipv6_ext_tcp(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x86DD);
    pb_ipv6(&p, 0, 1, 2);             /* HBH */
    pb_ip6_ext(&p, 60, 0);            /* HBH -> DestOpt */
    pb_ip6_ext(&p, 6, 1);             /* DestOpt (16B) -> TCP */
    pb_tcp(&p, 40000, 443, 0x02, 0);
    pb_payload(&p, "x");
    pb_finish(&p);

    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.key_inner.family, DF_AF_V6);
    CHECK_EQ(M.key_inner.proto, 6);
    CHECK_EQ(M.key_inner.sip[15], 1);
    CHECK_EQ(M.key_inner.dip[15], 2);
    CHECK_EQ(M.key_inner.dport, 443);
    CHECK_EQ(M.hdr[M.inner_l3].len, 40 + 8 + 16);
    CHECK_EQ(M.payload_len, 1);
}

static void test_ipv6_ext_depth(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x86DD);
    pb_ipv6(&p, 60, 1, 2);
    for (int i = 0; i < 9; i++)
        pb_ip6_ext(&p, 60, 0);
    pb_finish(&p);

    CHECK_EQ(parse(&p), DF_ANOM_IP6_EXT_DEPTH);
}

static void test_ipv6_fragments(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x86DD);
    pb_ipv6(&p, 44, 1, 2);
    pb_ip6_frag(&p, 17, 0, 1);        /* 首片 */
    pb_udp(&p, 5353, 5353);
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.frag, DF_FRAG_IS_FRAG | DF_FRAG_FIRST);
    CHECK_EQ(M.key_inner.proto, 17);
    CHECK_EQ(M.key_inner.sport, 5353);

    pb_init(&p);
    pb_eth(&p, 0x86DD);
    pb_ipv6(&p, 44, 1, 2);
    pb_ip6_frag(&p, 17, 100, 0);      /* 非首片 */
    pb_payload(&p, "fragment-data");
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.frag, DF_FRAG_IS_FRAG);
    CHECK_EQ(M.key_inner.proto, 17);
    CHECK_EQ(M.key_inner.sport, 0);
    CHECK_EQ(M.inner_l4, DF_IDX_NONE);
    CHECK_EQ(M.payload_len, 13);
}

static void test_ipv4_fragments(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4_ex(&p, 6, 1, 2, 0x2000, 0);   /* MF=1, offset 0 */
    pb_tcp(&p, 10, 20, 0, 0);
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.frag, DF_FRAG_IS_FRAG | DF_FRAG_FIRST);
    CHECK_EQ(M.key_inner.dport, 20);

    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4_ex(&p, 6, 1, 2, 185, 1);      /* offset 185*8，带 IP 选项 */
    pb_payload(&p, "abcdefgh");
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.frag, DF_FRAG_IS_FRAG);
    CHECK_EQ(M.key_inner.proto, 6);
    CHECK_EQ(M.key_inner.dport, 0);
    CHECK_EQ(M.payload_off, 14 + 24);
    CHECK_EQ(M.payload_len, 8);
}

static void test_gre_key_ipv4(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 47, IP(100, 0, 0, 1), IP(100, 0, 0, 2));
    pb_gre(&p, 0x2000 | 0x1000, 0x0800);  /* Key + Seq */
    pb_ipv4(&p, 17, IP(10, 9, 9, 1), IP(10, 9, 9, 2));
    pb_udp(&p, 1111, 2222);
    pb_payload(&p, "inner");
    pb_finish(&p);

    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.tunnel_depth, 1);
    CHECK_EQ(M.key_outer.proto, 47);
    CHECK_EQ(key_v4(M.key_outer.sip), IP(100, 0, 0, 1));
    CHECK_EQ(M.key_outer.sport, 0);
    CHECK_EQ(M.outer_l4, DF_IDX_NONE);
    CHECK_EQ(M.key_inner.proto, 17);
    CHECK_EQ(key_v4(M.key_inner.sip), IP(10, 9, 9, 1));
    CHECK_EQ(M.key_inner.sport, 1111);
    CHECK_EQ(M.key_inner.dport, 2222);
    CHECK_EQ(df_parse_find(&M, DF_HDR_GRE, 0)->len, 12);
    CHECK(df_parse_find(&M, DF_HDR_GRE, 0)->flags & DF_HF_TUNNEL_OUTER);
    CHECK_EQ(M.payload_len, 5);
}

static void test_gre_teb_and_mpls(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x86DD);
    pb_ipv6(&p, 47, 1, 2);
    pb_gre(&p, 0, 0x6558);                /* 透明以太网 */
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 6, IP(1, 2, 3, 4), IP(5, 6, 7, 8));
    pb_tcp(&p, 80, 8080, 0, 0);
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.key_outer.family, DF_AF_V6);
    CHECK_EQ(M.key_outer.proto, 47);
    CHECK_EQ(M.key_inner.family, DF_AF_V4);
    CHECK_EQ(M.key_inner.dport, 8080);
    CHECK_EQ(M.l2_proto, 0x86DD);

    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 47, 1, 2);
    pb_gre(&p, 0, 0x8847);                /* MPLS over GRE */
    pb_mpls(&p, 77, 1);
    pb_ipv4(&p, 17, 3, 4);
    pb_udp(&p, 9, 10);
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.nmpls, 1);
    CHECK_EQ(M.mpls_label[0], 77);
    CHECK_EQ(M.key_inner.dport, 10);
}

static void test_gre_unsupported(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 47, 1, 2);
    pb_gre(&p, 0x4000, 0x0800);           /* 路由位 */
    pb_zeros(&p, 40);
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_UNSUPPORTED);

    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 47, 1, 2);
    pb_gre(&p, 0x0001, 0x880B);           /* 增强 GRE（PPTP），不是异常 */
    pb_zeros(&p, 8);
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.tunnel_depth, 0);
}

static void test_ip_in_ip(void)
{
    struct pb p;

    /* 4in4 */
    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 4, IP(9, 9, 9, 9), IP(8, 8, 8, 8));
    pb_ipv4(&p, 6, IP(10, 0, 0, 1), IP(10, 0, 0, 2));
    pb_tcp(&p, 1, 2, 0, 0);
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.tunnel_depth, 1);
    CHECK_EQ(M.key_outer.proto, 4);
    CHECK_EQ(key_v4(M.key_outer.dip), IP(8, 8, 8, 8));
    CHECK_EQ(key_v4(M.key_inner.dip), IP(10, 0, 0, 2));
    CHECK(M.hdr[M.outer_l3].flags & DF_HF_TUNNEL_OUTER);

    /* 6in4 */
    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 41, 1, 2);
    pb_ipv6(&p, 17, 3, 4);
    pb_udp(&p, 7, 8);
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.key_inner.family, DF_AF_V6);
    CHECK_EQ(M.key_inner.dport, 8);

    /* 4in6 */
    pb_init(&p);
    pb_eth(&p, 0x86DD);
    pb_ipv6(&p, 4, 1, 2);
    pb_ipv4(&p, 17, 3, 4);
    pb_udp(&p, 7, 8);
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.key_outer.family, DF_AF_V6);
    CHECK_EQ(M.key_inner.family, DF_AF_V4);

    /* 6in6 */
    pb_init(&p);
    pb_eth(&p, 0x86DD);
    pb_ipv6(&p, 41, 1, 2);
    pb_ipv6(&p, 58, 3, 4);
    pb_icmp(&p, 128, 0);
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.key_inner.proto, 58);
    CHECK_EQ(M.key_inner.sport, 128);
    CHECK_EQ(M.key_inner.dip[15], 4);
}

static void test_vxlan(void)
{
    struct pb p;
    struct df_parse_cfg cfg = { .vxlan_port = {4789, 8472}, .n_vxlan_port = 2 };

    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 17, IP(192, 0, 2, 1), IP(192, 0, 2, 2));
    pb_udp(&p, 49152, 8472);
    pb_vxlan(&p, 5000);
    pb_eth(&p, 0x8100);
    pb_vlan(&p, 10, 0x0800);
    pb_ipv4(&p, 6, IP(10, 0, 0, 1), IP(10, 0, 0, 2));
    pb_tcp(&p, 3333, 80, 0x18, 0);
    pb_payload(&p, "hello");
    pb_finish(&p);

    CHECK_EQ(df_parse(p.b, (uint16_t)p.n, &cfg, &M), DF_ANOM_NONE);
    CHECK_EQ(M.tunnel_depth, 1);
    CHECK_EQ(M.key_outer.proto, 17);
    CHECK_EQ(M.key_outer.dport, 8472);
    CHECK_EQ(M.key_inner.proto, 6);
    CHECK_EQ(M.key_inner.sport, 3333);
    CHECK_EQ(M.nvlan, 1);
    CHECK_EQ(M.l2_proto, 0x0800);
    CHECK_EQ(M.payload_len, 5);

    /* 默认配置（NULL）只认 4789，8472 按普通 UDP 处理 */
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.tunnel_depth, 0);
    CHECK_EQ(M.key_inner.dport, 8472);
}

static void test_tunnel_depth(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x0800);
    for (int i = 0; i < DF_MAX_TUNNEL + 1; i++)
        pb_ipv4(&p, 4, 1, 2);
    pb_ipv4(&p, 6, 1, 2);
    pb_tcp(&p, 1, 2, 0, 0);
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_TUNNEL_DEPTH);
}

static void test_ipsec(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 50, 1, 2);
    pb_esp(&p, 0xdeadbeef);
    pb_zeros(&p, 32);
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.spi, 0xdeadbeef);
    CHECK_EQ(M.key_inner.proto, 50);
    CHECK_EQ(M.payload_len, 32);

    pb_init(&p);
    pb_eth(&p, 0x86DD);
    pb_ipv6(&p, 51, 1, 2);
    pb_ah(&p, 6, 0x01020304);
    pb_tcp(&p, 179, 30000, 0x18, 0);
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.spi, 0x01020304);
    CHECK_EQ(M.key_inner.proto, 6);
    CHECK_EQ(M.key_inner.sport, 179);
}

static void test_icmp_sctp_and_l2_only(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 1, 1, 2);
    pb_icmp(&p, 8, 0);
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.key_inner.proto, 1);
    CHECK_EQ(M.key_inner.sport, 8);
    CHECK_EQ(M.key_inner.dport, 0);

    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 132, 1, 2);
    pb_sctp(&p, 2905, 2905);
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.key_inner.proto, 132);
    CHECK_EQ(M.key_inner.dport, 2905);

    pb_init(&p);
    pb_eth(&p, 0x0806);                   /* ARP */
    pb_zeros(&p, 28);
    pb_finish(&p);
    CHECK_EQ(parse(&p), DF_ANOM_NONE);
    CHECK_EQ(M.l2_proto, 0x0806);
    CHECK_EQ(M.inner_l3, DF_IDX_NONE);
    CHECK_EQ(M.key_inner.family, DF_AF_NONE);
    CHECK_EQ(M.payload_off, 14);
    CHECK_EQ(M.payload_len, 28);
}

static void test_bad_headers(void)
{
    struct pb p;

    pb_init(&p);
    pb_eth(&p, 0x0800);
    pb_ipv4(&p, 6, 1, 2);
    pb_tcp(&p, 1, 2, 0, 0);
    pb_finish(&p);

    p.b[14] = 0x55;                       /* 版本 5 */
    CHECK_EQ(parse(&p), DF_ANOM_BAD_VER);
    p.b[14] = 0x44;                       /* IHL=4 */
    CHECK_EQ(parse(&p), DF_ANOM_BAD_HLEN);
    p.b[14] = 0x45;
    wr16(p.b + 16, 2000);                 /* 总长度超出报文 */
    CHECK_EQ(parse(&p), DF_ANOM_BAD_LEN);
    wr16(p.b + 16, 40);
    p.b[14 + 20 + 12] = 0x40;             /* TCP doff=4 */
    CHECK_EQ(parse(&p), DF_ANOM_BAD_HLEN);

    CHECK_EQ(df_parse(NULL, 100, NULL, &M), DF_ANOM_TRUNC);
    CHECK_EQ(df_parse(p.b, 0, NULL, &M), DF_ANOM_TRUNC);
}

/*
 * 截断测试：对每个合法报文的每个前缀长度解析一遍。
 * 解析器只能看到 [0, n) 的数据，这里把前缀拷贝到独立的堆内存里，
 * 越界读取在 ASan 构建下会被直接发现。
 */
static void truncate_all(const struct pb *p, const struct df_parse_cfg *cfg)
{
    for (uint32_t n = 0; n < p->n; n++) {
        uint8_t *buf = malloc(n ? n : 1);
        memcpy(buf, p->b, n);
        df_parse(buf, (uint16_t)n, cfg, &M);
        CHECK(M.nhdr <= DF_MAX_HDR);
        CHECK((uint32_t)M.payload_off + M.payload_len <= n);
        free(buf);
    }
}

static void test_truncation(void)
{
    struct pb p;
    struct df_parse_cfg cfg = { .vxlan_port = {4789}, .n_vxlan_port = 1 };

    pb_init(&p);
    pb_eth(&p, 0x8100);
    pb_vlan(&p, 5, 0x8847);
    pb_mpls(&p, 1, 0);
    pb_mpls(&p, 2, 1);
    pb_ipv4(&p, 17, 1, 2);
    pb_udp(&p, 1, 4789);
    pb_vxlan(&p, 7);
    pb_eth(&p, 0x86DD);
    pb_ipv6(&p, 0, 1, 2);
    pb_ip6_ext(&p, 44, 0);
    pb_ip6_frag(&p, 47, 0, 1);
    pb_gre(&p, 0xb000, 0x0800);
    pb_ipv4(&p, 51, 3, 4);
    pb_ah(&p, 6, 9);
    pb_tcp(&p, 1, 2, 0, 2);
    pb_payload(&p, "payload");
    pb_finish(&p);

    CHECK_EQ(df_parse(p.b, (uint16_t)p.n, &cfg, &M), DF_ANOM_NONE);
    CHECK_EQ(M.tunnel_depth, 2);
    CHECK_EQ(M.key_inner.proto, 6);
    CHECK_EQ(M.payload_len, 7);
    truncate_all(&p, &cfg);
}

/* 随机变异：在合法报文上随机改字节，检查不变式。确定性 PRNG，可复现。 */
static void test_random_mutation(void)
{
    struct pb base;
    struct df_parse_cfg cfg = { .vxlan_port = {4789}, .n_vxlan_port = 1 };
    uint64_t s = 0x9e3779b97f4a7c15ull;

    pb_init(&base);
    pb_eth(&base, 0x8100);
    pb_vlan(&base, 5, 0x0800);
    pb_ipv4(&base, 17, 1, 2);
    pb_udp(&base, 1, 4789);
    pb_vxlan(&base, 7);
    pb_eth(&base, 0x0800);
    pb_ipv4(&base, 47, 3, 4);
    pb_gre(&base, 0x2000, 0x86DD);
    pb_ipv6(&base, 6, 5, 6);
    pb_tcp(&base, 1, 2, 0, 0);
    pb_payload(&base, "0123456789abcdef");
    pb_finish(&base);

    for (int iter = 0; iter < 200000; iter++) {
        uint8_t buf[PB_MAX];
        uint32_t n = base.n;
        int nmut;

        memcpy(buf, base.b, n);
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        nmut = 1 + (int)(s % 4);
        for (int k = 0; k < nmut; k++) {
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            buf[s % n] = (uint8_t)(s >> 32);
        }
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        if (s & 1)
            n = (uint32_t)((s >> 8) % (n + 1));

        uint8_t *heap = malloc(n ? n : 1);
        memcpy(heap, buf, n);
        df_parse(heap, (uint16_t)n, &cfg, &M);
        free(heap);

        if (M.nhdr > DF_MAX_HDR || (uint32_t)M.payload_off + M.payload_len > n ||
            M.tunnel_depth > DF_MAX_TUNNEL + 1) {
            CHECK(0);
            break;
        }
    }
    CHECK(1);
}

int main(void)
{
    struct { const char *name; void (*fn)(void); } tests[] = {
        {"ipv4_tcp", test_ipv4_tcp},
        {"tcp_zero_payload_and_eth_padding", test_tcp_zero_payload_and_eth_padding},
        {"vlan3", test_vlan3},
        {"vlan4_anomaly", test_vlan4_anomaly},
        {"mpls4_ipv4", test_mpls4_ipv4},
        {"mpls5_anomaly", test_mpls5_anomaly},
        {"mpls_pw_cw_eth", test_mpls_pw_cw_eth},
        {"ipv6_ext_tcp", test_ipv6_ext_tcp},
        {"ipv6_ext_depth", test_ipv6_ext_depth},
        {"ipv6_fragments", test_ipv6_fragments},
        {"ipv4_fragments", test_ipv4_fragments},
        {"gre_key_ipv4", test_gre_key_ipv4},
        {"gre_teb_and_mpls", test_gre_teb_and_mpls},
        {"gre_unsupported", test_gre_unsupported},
        {"ip_in_ip", test_ip_in_ip},
        {"vxlan", test_vxlan},
        {"tunnel_depth", test_tunnel_depth},
        {"ipsec", test_ipsec},
        {"icmp_sctp_and_l2_only", test_icmp_sctp_and_l2_only},
        {"bad_headers", test_bad_headers},
        {"truncation", test_truncation},
        {"random_mutation", test_random_mutation},
    };
    int failed_tests = 0;

    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        int before = t_fail;
        tests[i].fn();
        if (t_fail != before) {
            failed_tests++;
            printf("[FAIL] %s\n", tests[i].name);
        } else {
            printf("[ OK ] %s\n", tests[i].name);
        }
    }
    printf("%d checks, %d failed, %d/%zu tests failed\n", t_checks, t_fail,
           failed_tests, sizeof(tests) / sizeof(tests[0]));
    return t_fail ? 1 : 0;
}
