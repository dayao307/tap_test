/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef DF_UTIL_H
#define DF_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define DF_LIKELY(x)   __builtin_expect(!!(x), 1)
#define DF_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define DF_ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define DF_MIN(a, b) ((a) < (b) ? (a) : (b))
#define DF_MAX(a, b) ((a) > (b) ? (a) : (b))

static inline uint16_t df_rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t df_rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static inline void df_wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void df_wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static inline void df_wr64(uint8_t *p, uint64_t v)
{
    df_wr32(p, (uint32_t)(v >> 32));
    df_wr32(p + 4, (uint32_t)v);
}

/* 64 位字符串 hash（FNV-1a + 末尾混合），用于域名、URL 等变长 key */
static inline uint64_t df_hash64(const void *data, size_t len, uint64_t seed)
{
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = 0xcbf29ce484222325ull ^ seed;

    for (size_t i = 0; i < len; i++) {
        h ^= p[i];
        h *= 0x100000001b3ull;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdull;
    h ^= h >> 33;
    return h;
}

/* 常数时间比较，用于 token 校验 */
static inline int df_ct_equal(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    unsigned char d = (unsigned char)(la != lb);

    for (size_t i = 0; i < la && i < lb; i++)
        d |= (unsigned char)(a[i] ^ b[i]);
    return d == 0;
}

enum df_log_level { DF_LOG_ERR = 0, DF_LOG_WARN, DF_LOG_INFO, DF_LOG_DEBUG };
extern int df_log_level;
void df_log(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
#define DF_ERR(...)   df_log(DF_LOG_ERR, __VA_ARGS__)
#define DF_WARN(...)  df_log(DF_LOG_WARN, __VA_ARGS__)
#define DF_INFO(...)  df_log(DF_LOG_INFO, __VA_ARGS__)
#define DF_DEBUG(...) do { if (df_log_level >= DF_LOG_DEBUG) df_log(DF_LOG_DEBUG, __VA_ARGS__); } while (0)

/* 错误信息缓冲：控制面函数失败时写入原因，返回给 REST 调用方 */
struct df_err {
    char msg[256];
};
#define DF_ERRF(e, ...) do { if (e) snprintf((e)->msg, sizeof((e)->msg), __VA_ARGS__); } while (0)

#endif /* DF_UTIL_H */
