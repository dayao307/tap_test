/* SPDX-License-Identifier: BSD-3-Clause */
/* 最小 HTTP/1.1 服务端：单线程，一次处理一个请求，每个连接只处理一个请求。 */
#ifndef DF_HTTP_H
#define DF_HTTP_H

#include <stddef.h>

#include "common/df_json.h"
#include "common/df_util.h"

struct df_http_req {
    char   method[8];
    char   path[512];
    char   query[1024];
    char   auth[256];
    char  *body;
    size_t body_len;
};

struct df_http_resp {
    int          status;
    struct df_jw body;
};

typedef void (*df_http_handler)(void *ctx, const struct df_http_req *rq, struct df_http_resp *rs);

struct df_http_srv;

struct df_http_srv *df_http_listen(const char *addr_port, size_t max_body, struct df_err *e);
/* 等待最多 timeout_ms，处理到来的一个连接。返回 1 处理了请求，0 超时，-1 出错 */
int df_http_poll(struct df_http_srv *s, int timeout_ms, df_http_handler h, void *ctx);
void df_http_close(struct df_http_srv *s);

/* 查询参数，返回 1 表示存在 */
int df_http_query(const struct df_http_req *rq, const char *key, char *out, size_t outlen);

/* 解析一段完整的请求报文（测试和模糊测试用）；返回 0 成功，HTTP 错误码表示失败 */
int df_http_parse_head(const char *buf, size_t len, struct df_http_req *rq, size_t *content_len,
                       int *expect_continue, size_t *head_len);

#endif /* DF_HTTP_H */
