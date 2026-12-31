/* SPDX-License-Identifier: BSD-3-Clause */
/* 最小 HTTP/1.1 服务端：单线程，一次处理一个请求，每个连接只处理一个请求；支持流式（chunked）响应。 */
#ifndef DF_HTTP_H
#define DF_HTTP_H

#include <stddef.h>
#include <stdint.h>

#include "common/df_json.h"
#include "common/df_util.h"

struct df_http_req {
    char    method[8];
    char    path[512];
    char    query[1024];
    char    auth[256];
    char   *body;
    size_t  body_len;
    uint8_t http10;          /* 请求行是 HTTP/1.0：流式响应不能用 chunked */
};

/*
 * 流式响应（结果很大、不能先整体放进内存时）：处理函数设置 stream 后返回（status < 400），
 * body 里已有的内容作为第一段。服务端先发响应头（Transfer-Encoding: chunked；HTTP/1.0 客户端
 * 不分块、以关闭连接结束），再反复调用 stream(ctx, out)：每次向 out 追加下一段，返回 1 还有、
 * 0 结束、-1 出错（直接断开连接，客户端看到的是不完整的响应）。每段发出后 out 被清空。
 * 结束、出错或客户端断开后调用 stream_done(ctx, ok)（ok 为 1 表示完整发出），由它释放 ctx。
 * 发送期间控制线程被占用，套接字发送超时 2 秒（客户端停止读取时中止）。
 */
typedef int (*df_http_stream_fn)(void *ctx, struct df_jw *out);

struct df_http_resp {
    int               status;
    struct df_jw      body;
    df_http_stream_fn stream;
    void             *stream_ctx;
    void            (*stream_done)(void *ctx, int ok);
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

/* 清空生成器内容（保留缓冲区），流式响应每段之间用 */
void df_http_jw_reset(struct df_jw *w);

#endif /* DF_HTTP_H */
