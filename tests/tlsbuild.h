/* SPDX-License-Identifier: BSD-3-Clause */
/* 测试用 TLS ClientHello 构造器 */
#ifndef TLSBUILD_H
#define TLSBUILD_H

#include <stdint.h>
#include <string.h>

/* 生成带 SNI 的 ClientHello 记录；pad 为额外 padding 扩展长度（模拟后量子密钥交换的大包） */
static inline uint32_t tls_client_hello(uint8_t *out, const char *sni, uint32_t pad)
{
    uint8_t *p = out;
    uint32_t sl = (uint32_t)strlen(sni);
    uint8_t *rec_len, *hs_len, *ext_len;
    uint32_t n;

    *p++ = 0x16; *p++ = 0x03; *p++ = 0x01;
    rec_len = p; p += 2;
    *p++ = 0x01;                          /* ClientHello */
    hs_len = p; p += 3;
    *p++ = 0x03; *p++ = 0x03;             /* TLS 1.2 */
    memset(p, 0xab, 32); p += 32;         /* random */
    *p++ = 32; memset(p, 0xcd, 32); p += 32;  /* session id */
    *p++ = 0; *p++ = 4; *p++ = 0x13; *p++ = 0x01; *p++ = 0x13; *p++ = 0x02;
    *p++ = 1; *p++ = 0;                   /* compression null */
    ext_len = p; p += 2;
    /* 先放一个无关扩展 */
    *p++ = 0x00; *p++ = 0x2b; *p++ = 0; *p++ = 3; *p++ = 2; *p++ = 0x03; *p++ = 0x04;
    if (sl) {
        *p++ = 0; *p++ = 0;               /* server_name */
        *p++ = (uint8_t)((sl + 5) >> 8); *p++ = (uint8_t)(sl + 5);
        *p++ = (uint8_t)((sl + 3) >> 8); *p++ = (uint8_t)(sl + 3);
        *p++ = 0;
        *p++ = (uint8_t)(sl >> 8); *p++ = (uint8_t)sl;
        memcpy(p, sni, sl); p += sl;
    }
    if (pad) {
        *p++ = 0x00; *p++ = 0x15;         /* padding */
        *p++ = (uint8_t)(pad >> 8); *p++ = (uint8_t)pad;
        memset(p, 0, pad); p += pad;
    }
    n = (uint32_t)(p - ext_len - 2);
    ext_len[0] = (uint8_t)(n >> 8); ext_len[1] = (uint8_t)n;
    n = (uint32_t)(p - hs_len - 3);
    hs_len[0] = (uint8_t)(n >> 16); hs_len[1] = (uint8_t)(n >> 8); hs_len[2] = (uint8_t)n;
    n = (uint32_t)(p - rec_len - 2);
    rec_len[0] = (uint8_t)(n >> 8); rec_len[1] = (uint8_t)n;
    return (uint32_t)(p - out);
}

#endif /* TLSBUILD_H */
