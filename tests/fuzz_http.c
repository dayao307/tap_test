/* SPDX-License-Identifier: BSD-3-Clause */
/* libFuzzer 入口：任意字节作为 HTTP 请求头解析，不能越界，结果满足基本不变式。 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "ctrl/df_http.h"

static void check_cstr(const char *s, size_t cap)
{
    if (memchr(s, '\0', cap) == NULL)
        __builtin_trap();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char *const keys[] = {"commit", "type", "offset", "limit", "ids", "top", "rule", ""};
    struct df_http_req rq;
    size_t clen = 0, hlen = 0;
    int expect = 0, st;
    char out[64], key[16];

    st = df_http_parse_head((const char *)data, size, &rq, &clen, &expect, &hlen);
    if (st != 0) {
        if (st != 400 && st != 411 && st != 431)
            __builtin_trap();
        return 0;
    }
    if (hlen < 4 || hlen > size || memcmp(data + hlen - 4, "\r\n\r\n", 4) != 0)
        __builtin_trap();
    check_cstr(rq.method, sizeof(rq.method));
    check_cstr(rq.path, sizeof(rq.path));
    check_cstr(rq.query, sizeof(rq.query));
    check_cstr(rq.auth, sizeof(rq.auth));
    /* 方法名可能含 NUL（解析器不校验字符），这里只检查内存安全相关的不变式 */
    if (rq.path[0] != '/' || (expect != 0 && expect != 1))
        __builtin_trap();

    /* 查询参数：固定的键，加上从查询串本身取的一个键 */
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
        if (df_http_query(&rq, keys[i], out, sizeof(out)) && strlen(out) >= sizeof(out))
            __builtin_trap();
    {
        size_t k = strcspn(rq.query, "=&");
        if (k >= sizeof(key))
            k = sizeof(key) - 1;
        memcpy(key, rq.query, k);
        key[k] = '\0';
        if (df_http_query(&rq, key, out, 1) && out[0] != '\0')
            __builtin_trap();
    }
    return 0;
}
