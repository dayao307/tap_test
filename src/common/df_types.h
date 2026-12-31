/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef DF_TYPES_H
#define DF_TYPES_H

#include <stdint.h>

#define DF_AF_NONE 0
#define DF_AF_V4   4
#define DF_AF_V6   6

/*
 * 五元组匹配 key。端口为主机字节序，IP 为网络字节序原样拷贝。
 * ICMP/ICMPv6 报文：sport = type，dport = code。
 * IP 非首片：端口为 0，由流模块根据首片补全。
 */
struct df_key5 {
    uint8_t  family;     /* DF_AF_V4 / DF_AF_V6 / DF_AF_NONE */
    uint8_t  proto;      /* IPv4 协议号，或 IPv6 扩展头之后的 next header */
    uint16_t sport;
    uint16_t dport;
    uint8_t  sip[16];    /* IPv4 只用前 4 字节 */
    uint8_t  dip[16];
};

#endif /* DF_TYPES_H */
