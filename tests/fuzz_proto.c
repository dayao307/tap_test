/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * libFuzzer 入口：应用层信息提取（src/proto/df_proto.h）。
 *
 * 同一份输入除了整体解析一次，还取若干前缀长度再解析（模拟 HTTP 请求、TLS ClientHello
 * 被切成任意长度的 TCP 段）。每个前缀都复制到恰好等长的堆缓冲区，读越界由 ASan 报告；
 * 输出缓冲区也按约定的最小长度单独分配（SNI 为 DF_HOST_MAX + 1 字节），写越界同样会被报告。
 *
 * 检查的不变式：
 *   - 返回值只能是 DF_PX_NONE / DF_PX_FOUND / DF_PX_MORE；df_http_is_method 返回 0 或方法长度，
 *     df_tls_is_handshake 返回 0 或 1；
 *   - 输出长度不超过 DF_HOST_MAX / DF_URL_MAX，字符串在长度处以 NUL 结尾；
 *   - 域名已规范化：没有大写字母、没有末尾的点；HTTP Host 已去掉端口；
 *   - HTTP 的 URL 以 Host 开头；
 *   - TLS 返回 DF_PX_MORE 时 need 大于当前长度，且不超过一条 TLS 记录的上限；
 *   - 前缀一致性（跨包拼接依赖这条）：非空前缀得到 FOUND 时，完整输入必须得到相同结果；
 *     完整输入得到 FOUND 时，非空前缀只能是 FOUND（结果相同）或 MORE；
 *     TLS 前缀返回 MORE 且 need 不超过已有数据时，取 need 字节再解析必须有进展。
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "proto/df_proto.h"

#define MAX_INPUT   65536u                    /* 更长的输入只取前 64KB，保证单次执行足够快 */
#define TLS_REC_MAX (5u + 16384u + 2048u)     /* TLS 记录头 + 最大密文长度 */
#define MAX_CUTS    64

#define CHECK(c)                                                                      \
    do {                                                                              \
        if (!(c)) {                                                                   \
            fprintf(stderr, "fuzz_proto: %s:%d: check failed: %s\n", __FILE__, __LINE__, \
                    #c);                                                              \
            abort();                                                                  \
        }                                                                             \
    } while (0)

struct http_res {
    int      r;
    int      method;
    uint16_t host_len, url_len;
    char     host[DF_HOST_MAX + 1];
    char     url[DF_URL_MAX + 1];
};

struct tls_res {
    int      r;
    int      hs;
    uint16_t sni_len;
    uint32_t need;
    char     sni[DF_HOST_MAX + 1];
};

/* 复制到恰好 n 字节的堆缓冲区（n 为 0 时也分配 1 字节，但不让被测函数读到它） */
static uint8_t *dup_exact(const uint8_t *p, uint32_t n)
{
    uint8_t *b = malloc(n ? n : 1);

    CHECK(b != NULL);
    if (n)
        memcpy(b, p, n);
    return b;
}

static void check_host(const char *s, uint16_t n, int http)
{
    CHECK(n >= 1 && n <= DF_HOST_MAX);
    CHECK(s[n] == '\0');
    CHECK(s[n - 1] != '.');
    for (uint16_t i = 0; i < n; i++)
        CHECK(!(s[i] >= 'A' && s[i] <= 'Z'));
    /* HTTP Host 去掉端口；IPv6 字面量 [::1]:80 保留方括号内的冒号 */
    if (http && s[0] != '[')
        CHECK(memchr(s, ':', n) == NULL);
}

static void check_method(const uint8_t *p, uint32_t n, int m)
{
    uint32_t k;

    CHECK(m == 0 || (m >= 4 && m <= 8));
    if (m == 0)
        return;
    CHECK(n > 0);
    /* 已有的字节必须是方法名的前缀：大写字母，第 m 个字节是空格 */
    k = n < (uint32_t)m - 1 ? n : (uint32_t)m - 1;
    for (uint32_t i = 0; i < k; i++)
        CHECK(p[i] >= 'A' && p[i] <= 'Z');
    if (n >= (uint32_t)m)
        CHECK(p[m - 1] == ' ');
}

static void run_http(const uint8_t *p, uint32_t n, struct http_res *out)
{
    struct df_http_info *hi = malloc(sizeof(*hi));   /* 单独分配：写出结构体会被 ASan 发现 */

    CHECK(hi != NULL);
    memset(hi, 0xa5, sizeof(*hi));                   /* 没写 NUL 时能看出来 */
    out->r = df_http_parse(p, n, hi);
    out->method = df_http_is_method(p, n);
    CHECK(out->r == DF_PX_NONE || out->r == DF_PX_FOUND || out->r == DF_PX_MORE);
    check_method(p, n, out->method);
    CHECK(hi->host_len <= DF_HOST_MAX && hi->url_len <= DF_URL_MAX);
    CHECK(hi->host[hi->host_len] == '\0' && hi->url[hi->url_len] == '\0');
    if (out->r != DF_PX_NONE)
        CHECK(out->method > 0);
    if (out->r == DF_PX_FOUND) {
        check_host(hi->host, hi->host_len, 1);
        CHECK(hi->url_len > hi->host_len);            /* host 之后至少有路径或补上的 "/" */
        CHECK(memcmp(hi->url, hi->host, hi->host_len) == 0);
    }
    out->host_len = hi->host_len;
    out->url_len = hi->url_len;
    memcpy(out->host, hi->host, (size_t)hi->host_len + 1);
    memcpy(out->url, hi->url, (size_t)hi->url_len + 1);
    free(hi);
}

static void run_tls(const uint8_t *p, uint32_t n, struct tls_res *out)
{
    char *sni = malloc(DF_HOST_MAX + 1);              /* 调用方约定的最小长度 */
    uint16_t sl = 0xffff;
    uint32_t need = 0xffffffffu;

    CHECK(sni != NULL);
    memset(sni, 0xa5, DF_HOST_MAX + 1);
    out->r = df_tls_sni(p, n, sni, &sl, &need);
    out->hs = df_tls_is_handshake(p, n);
    CHECK(out->r == DF_PX_NONE || out->r == DF_PX_FOUND || out->r == DF_PX_MORE);
    CHECK(out->hs == 0 || out->hs == 1);
    if (out->hs)
        CHECK(n >= 1 && p[0] == 0x16);
    if (out->r != DF_PX_NONE)
        CHECK(out->hs == 1);
    if (out->r == DF_PX_MORE)
        CHECK(need > n && need <= TLS_REC_MAX);
    out->sni_len = 0;
    out->sni[0] = '\0';
    if (out->r == DF_PX_FOUND) {
        check_host(sni, sl, 0);
        out->sni_len = sl;
        memcpy(out->sni, sni, (size_t)sl + 1);
    }
    out->need = out->r == DF_PX_MORE ? need : 0;
    free(sni);
}

static int same_http(const struct http_res *a, const struct http_res *b)
{
    return a->r == b->r && a->host_len == b->host_len && a->url_len == b->url_len &&
           memcmp(a->host, b->host, a->host_len) == 0 && memcmp(a->url, b->url, a->url_len) == 0;
}

static int same_tls(const struct tls_res *a, const struct tls_res *b)
{
    return a->r == b->r && a->sni_len == b->sni_len && memcmp(a->sni, b->sni, a->sni_len) == 0;
}

static void add_cut(uint32_t *cuts, unsigned *nc, uint32_t v, uint32_t size)
{
    if (v == 0 || v >= size || *nc >= MAX_CUTS)
        return;
    for (unsigned i = 0; i < *nc; i++)
        if (cuts[i] == v)
            return;
    cuts[(*nc)++] = v;
}

/* 一个前缀：两种协议分别检查，并与完整输入的结果比较 */
static void check_prefix(const uint8_t *data, uint32_t size, uint32_t l, const struct http_res *fh,
                         const struct tls_res *ft)
{
    static struct http_res ph;                        /* 结构较大，放静态区；libFuzzer 单线程调用 */
    struct tls_res pt;
    uint8_t *b = dup_exact(data, l);

    run_http(b, l, &ph);
    if (ph.r == DF_PX_FOUND)
        CHECK(same_http(&ph, fh));
    if (fh->r == DF_PX_FOUND)
        CHECK(ph.r != DF_PX_NONE);
    if (fh->method > 0) {
        CHECK(ph.method > 0);
        if (l >= (uint32_t)fh->method)
            CHECK(ph.method == fh->method);
    }

    run_tls(b, l, &pt);
    if (pt.r == DF_PX_FOUND)
        CHECK(same_tls(&pt, ft));
    if (ft->r == DF_PX_FOUND) {
        CHECK(pt.r == DF_PX_FOUND || pt.r == DF_PX_MORE);
        if (pt.r == DF_PX_MORE)
            CHECK(pt.need <= size);                  /* 完整输入里已经有足够的数据 */
    }
    free(b);

    /* 按 need 补齐数据后再解析，必须有进展（不能以同样的 need 再要一次） */
    if (pt.r == DF_PX_MORE && pt.need <= size) {
        struct tls_res nt;
        uint8_t *nb = dup_exact(data, pt.need);
        run_tls(nb, pt.need, &nt);
        CHECK(nt.r != DF_PX_MORE || nt.need > pt.need);
        free(nb);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t len)
{
    static struct http_res fh;
    struct tls_res ft;
    uint32_t size = len > MAX_INPUT ? MAX_INPUT : (uint32_t)len;
    uint32_t cuts[MAX_CUTS], h = 2166136261u;
    unsigned nc = 0, nl = 0;
    uint8_t *b = dup_exact(data, size);

    run_http(b, size, &fh);
    run_tls(b, size, &ft);
    free(b);

    /* 切分点：前 16 个长度、换行符前后、一半、最后一个字节之前、TLS 记录边界、几个伪随机位置 */
    for (uint32_t i = 1; i <= 16; i++)
        add_cut(cuts, &nc, i, size);
    for (uint32_t i = 0; i < size && nl < 8; i++)
        if (data[i] == '\n') {
            add_cut(cuts, &nc, i, size);
            add_cut(cuts, &nc, i + 1, size);
            nl++;
        }
    add_cut(cuts, &nc, size / 2, size);
    add_cut(cuts, &nc, size - 1, size);
    if (size >= 5) {
        uint32_t rec = 5u + (((uint32_t)data[3] << 8) | data[4]);
        add_cut(cuts, &nc, rec - 1, size);
        add_cut(cuts, &nc, rec, size);
    }
    for (uint32_t i = 0; i < size && i < 64; i++)
        h = (h ^ data[i]) * 16777619u;
    for (unsigned k = 0; k < 4 && size > 1; k++) {
        h ^= h << 13;
        h ^= h >> 17;
        h ^= h << 5;
        add_cut(cuts, &nc, 1 + h % (size - 1), size);
    }

    for (unsigned i = 0; i < nc; i++)
        check_prefix(data, size, cuts[i], &fh, &ft);
    return 0;
}
