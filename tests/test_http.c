/* SPDX-License-Identifier: BSD-3-Clause */
/* df_http.c 测试：请求头解析、查询参数，以及经过 127.0.0.1 真实套接字的往返。不依赖 DPDK。 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "common/df_json.h"
#include "ctrl/df_http.h"
#include "test_main.h"

int t_fail;
int t_checks;

static int ph(const char *s, struct df_http_req *rq, size_t *cl, int *ex, size_t *hl)
{
    return df_http_parse_head(s, strlen(s), rq, cl, ex, hl);
}

/* 只关心返回码 */
static int ph_st(const char *s)
{
    struct df_http_req rq;
    size_t cl, hl;
    int ex;

    return ph(s, &rq, &cl, &ex, &hl);
}

/* ---------------- 请求头解析 ---------------- */

static void test_parse_ok(void)
{
    struct df_http_req rq;
    size_t cl = 99, hl = 0;
    int ex = 9;
    const char *s;

    s = "GET /api/v1/status HTTP/1.1\r\nHost: a\r\n\r\n";
    CHECK_EQ(ph(s, &rq, &cl, &ex, &hl), 0);
    CHECK_STR(rq.method, "GET");
    CHECK_STR(rq.path, "/api/v1/status");
    CHECK_STR(rq.query, "");
    CHECK_STR(rq.auth, "");
    CHECK_EQ(cl, 0);
    CHECK_EQ(ex, 0);
    CHECK_EQ(hl, strlen(s));
    CHECK(rq.body == NULL && rq.body_len == 0);

    s = "POST /a/b?commit=1&x=%20 HTTP/1.1\r\nContent-Length: 5\r\nAuthorization: Bearer abc\r\n\r\nhello";
    CHECK_EQ(ph(s, &rq, &cl, &ex, &hl), 0);
    CHECK_STR(rq.method, "POST");
    CHECK_STR(rq.path, "/a/b");
    CHECK_STR(rq.query, "commit=1&x=%20");
    CHECK_STR(rq.auth, "Bearer abc");
    CHECK_EQ(cl, 5);
    CHECK_EQ(hl, strlen(s) - 5);

    /* 头部名字不区分大小写，值前面的空白跳过 */
    s = "PUT /x HTTP/1.0\r\ncontent-LENGTH:\t 12\r\nAUTHORIZATION:   Bearer  t\r\nX-Other: 1\r\nno colon line\r\n\r\n";
    CHECK_EQ(ph(s, &rq, &cl, &ex, &hl), 0);
    CHECK_STR(rq.method, "PUT");
    CHECK_EQ(cl, 12);
    CHECK_STR(rq.auth, "Bearer  t");
    CHECK_EQ(ph_st("DELETE /x/1 HTTP/1.1\r\n\r\n"), 0);
    CHECK_EQ(ph_st("OPTIONS / HTTP/1.1\r\n\r\n"), 0);       /* 7 字节方法名是上限 */

    /* Expect */
    CHECK_EQ(ph("POST /e HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n", &rq, &cl, &ex, &hl), 0);
    CHECK_EQ(ex, 1);
    CHECK_EQ(cl, 3);
    CHECK_EQ(ph("POST /e HTTP/1.1\r\nexpect:100-Continue\r\n\r\n", &rq, &cl, &ex, &hl), 0);
    CHECK_EQ(ex, 1);
    CHECK_EQ(ph("POST /e HTTP/1.1\r\nExpect: 200-ok\r\n\r\n", &rq, &cl, &ex, &hl), 0);
    CHECK_EQ(ex, 0);

    /* 头部后面多出来的字节不影响 head_len */
    s = "GET /h HTTP/1.1\r\n\r\nGET /next HTTP/1.1\r\n\r\n";
    CHECK_EQ(ph(s, &rq, &cl, &ex, &hl), 0);
    CHECK_EQ(hl, strlen("GET /h HTTP/1.1\r\n\r\n"));
    CHECK_STR(rq.path, "/h");

    /* 长度上限：path 511、query 1023 字节可以 */
    {
        char b[2048];
        int n = snprintf(b, sizeof(b), "GET /%0510d HTTP/1.1\r\n\r\n", 0);
        CHECK(n > 0);
        CHECK_EQ(ph(b, &rq, &cl, &ex, &hl), 0);
        CHECK_EQ(strlen(rq.path), 511);
        memset(b, 0, sizeof(b));
        memcpy(b, "GET /q?", 7);
        memset(b + 7, 'k', 1023);
        strcat(b, " HTTP/1.1\r\n\r\n");
        CHECK_EQ(ph(b, &rq, &cl, &ex, &hl), 0);
        CHECK_EQ(strlen(rq.query), 1023);
        memset(b, 0, sizeof(b));
        memcpy(b, "GET / HTTP/1.1\r\nAuthorization: ", 31);
        memset(b + 31, 't', 255);
        strcat(b, "\r\n\r\n");
        CHECK_EQ(ph(b, &rq, &cl, &ex, &hl), 0);
        CHECK_EQ(strlen(rq.auth), 255);
    }
}

static void test_parse_bad(void)
{
    char b[2048];
    struct df_http_req rq;
    size_t cl = 0, hl;
    int ex, st;

    /* 头部不完整 */
    CHECK_EQ(df_http_parse_head("", 0, &rq, &cl, &ex, &hl), 431);
    CHECK_EQ(ph_st("GET / HTTP/1.1\r\n"), 431);
    CHECK_EQ(ph_st("GET / HTTP/1.1\r\nHost: a\r\n\r"), 431);
    CHECK_EQ(ph_st("GET / HTTP/1.1\n\n"), 431);           /* 只认 CRLF */
    /* 请求行 */
    CHECK_EQ(ph_st("\r\n\r\n"), 400);
    CHECK_EQ(ph_st("GET\r\n\r\n"), 400);                  /* 缺空格 */
    CHECK_EQ(ph_st("GET /x\r\n\r\n"), 400);               /* 只有一个空格 */
    CHECK_EQ(ph_st("GET\t/x\tHTTP/1.1\r\n\r\n"), 400);
    CHECK_EQ(ph_st(" /x HTTP/1.1\r\n\r\n"), 400);         /* 空方法 */
    CHECK_EQ(ph_st("PROPFIND /x HTTP/1.1\r\n\r\n"), 400); /* 方法名 8 字节 */
    CHECK_EQ(ph_st("GET x HTTP/1.1\r\n\r\n"), 400);       /* path 不以 / 开头 */
    CHECK_EQ(ph_st("GET  HTTP/1.1\r\n\r\n"), 400);        /* 空 path */
    CHECK_EQ(ph_st("GET ?a=1 HTTP/1.1\r\n\r\n"), 400);
    CHECK_EQ(ph_st("GET /a\rb HTTP/1.1\r\n\r\n"), 400);   /* 请求行里的裸 CR */
    snprintf(b, sizeof(b), "GET /%0511d HTTP/1.1\r\n\r\n", 0);
    CHECK_EQ(ph_st(b), 400);                              /* 超长 path */
    memset(b, 0, sizeof(b));
    memcpy(b, "GET /q?", 7);
    memset(b + 7, 'k', 1024);
    strcat(b, " HTTP/1.1\r\n\r\n");
    CHECK_EQ(ph_st(b), 400);                              /* 超长 query */
    memset(b, 0, sizeof(b));
    memcpy(b, "GET / HTTP/1.1\r\nAuthorization: ", 31);
    memset(b + 31, 't', 256);
    strcat(b, "\r\n\r\n");
    CHECK_EQ(ph_st(b), 431);                              /* 超长 Authorization */
    /* Content-Length */
    CHECK_EQ(ph_st("POST / HTTP/1.1\r\nContent-Length: abc\r\n\r\n"), 400);
    CHECK_EQ(ph_st("POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n"), 400);
    CHECK_EQ(ph_st("POST / HTTP/1.1\r\nContent-Length:\r\n\r\n"), 400);
    CHECK_EQ(ph_st("POST / HTTP/1.1\r\nContent-Length: 12x\r\n\r\n"), 400);
    CHECK_EQ(ph_st("POST / HTTP/1.1\r\nContent-Length: 123456789012345678901234\r\n\r\n"), 400);
    st = ph("POST / HTTP/1.1\r\nContent-Length: 5 \r\n\r\n", &rq, &cl, &ex, &hl);
    CHECK(st == 400 || (st == 0 && cl == 5));
    /* 溢出：要么直接拒绝，要么大到一定会被 max_body 拒绝 */
    st = ph("POST / HTTP/1.1\r\nContent-Length: 99999999999999999999\r\n\r\n", &rq, &cl, &ex, &hl);
    CHECK(st == 400 || (st == 0 && cl > ((size_t)1 << 40)));
    /* 不支持 chunked */
    CHECK_EQ(ph_st("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"), 411);
    CHECK_EQ(ph_st("POST / HTTP/1.1\r\ntransfer-encoding: identity\r\nContent-Length: 1\r\n\r\n"), 411);
}

static void test_query(void)
{
    struct df_http_req rq;
    char out[64];

    memset(&rq, 0, sizeof(rq));
    strcpy(rq.query, "a=1&bb=22&c&d=&e=x=y&ab=7");
    CHECK_EQ(df_http_query(&rq, "a", out, sizeof(out)), 1);
    CHECK_STR(out, "1");
    CHECK_EQ(df_http_query(&rq, "bb", out, sizeof(out)), 1);
    CHECK_STR(out, "22");
    CHECK_EQ(df_http_query(&rq, "b", out, sizeof(out)), 0);     /* 前缀不算 */
    strcpy(out, "zz");
    CHECK_EQ(df_http_query(&rq, "c", out, sizeof(out)), 1);     /* 只有键 */
    CHECK_STR(out, "");
    CHECK_EQ(df_http_query(&rq, "d", out, sizeof(out)), 1);
    CHECK_STR(out, "");
    CHECK_EQ(df_http_query(&rq, "e", out, sizeof(out)), 1);
    CHECK_STR(out, "x=y");
    CHECK_EQ(df_http_query(&rq, "ab", out, sizeof(out)), 1);
    CHECK_STR(out, "7");
    CHECK_EQ(df_http_query(&rq, "f", out, sizeof(out)), 0);
    CHECK_EQ(df_http_query(&rq, "bb", out, 2), 1);              /* 截断 */
    CHECK_STR(out, "2");
    CHECK_EQ(df_http_query(&rq, "bb", out, 1), 1);
    CHECK_STR(out, "");
    rq.query[0] = '\0';
    CHECK_EQ(df_http_query(&rq, "a", out, sizeof(out)), 0);
    strcpy(rq.query, "&&a=5&");
    CHECK_EQ(df_http_query(&rq, "a", out, sizeof(out)), 1);
    CHECK_STR(out, "5");
}

/* ---------------- 套接字往返 ---------------- */

#define MAX_BODY (1u << 20)

struct seen {
    int      calls;
    char     method[8], path[512], query[1024], auth[256];
    size_t   body_len;
    uint64_t sum;
    int      body_nul;
    int      status;          /* 处理函数要回的状态码 */
};

static uint64_t csum(const char *p, size_t n)
{
    uint64_t s = 1469598103934665603ull;
    for (size_t i = 0; i < n; i++)
        s = (s ^ (unsigned char)p[i]) * 1099511628211ull;
    return s;
}

static void handler(void *ctx, const struct df_http_req *rq, struct df_http_resp *rs)
{
    struct seen *s = ctx;

    s->calls++;
    memcpy(s->method, rq->method, sizeof(s->method));
    memcpy(s->path, rq->path, sizeof(s->path));
    memcpy(s->query, rq->query, sizeof(s->query));
    memcpy(s->auth, rq->auth, sizeof(s->auth));
    s->body_len = rq->body_len;
    s->sum = csum(rq->body, rq->body_len);
    s->body_nul = rq->body != NULL && rq->body[rq->body_len] == '\0';
    rs->status = s->status;
    df_jw_obj(&rs->body);
    df_jw_kstr(&rs->body, "path", rq->path);
    df_jw_kuint(&rs->body, "len", rq->body_len);
    df_jw_kuint(&rs->body, "sum", s->sum);
    df_jw_obj_end(&rs->body);
}

struct client {
    uint16_t    port;
    const char *head;
    size_t      head_len;      /* 0 表示 strlen(head) */
    const char *body;
    size_t      body_len;
    int         with_head;     /* body 与头部一起发 */
    int         wait_continue; /* 先等 100 Continue 再发 body */
    int         half_close;    /* 发完后关闭写方向（模拟客户端中途断开） */
    int         got_continue;
    char        resp[16384];
    size_t      n;
};

static int send_all(int fd, const char *p, size_t n)
{
    while (n) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w <= 0) {
            if (w < 0 && errno == EINTR)
                continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static void *client_main(void *arg)
{
    struct client *c = arg;
    struct sockaddr_in sa;
    struct timeval tv = {.tv_sec = 10};
    size_t hl = c->head_len ? c->head_len : strlen(c->head);
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ssize_t r;

    if (fd < 0)
        return NULL;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(c->port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0)
        goto out;
    if (c->with_head && c->body) {
        char *all = malloc(hl + c->body_len);
        if (all == NULL)
            goto out;
        memcpy(all, c->head, hl);
        memcpy(all + hl, c->body, c->body_len);
        r = send_all(fd, all, hl + c->body_len);
        free(all);
        if (r < 0)
            goto out;
    } else if (hl && send_all(fd, c->head, hl) < 0) {
        goto out;
    }
    if (c->wait_continue) {
        /* 读到中间响应的空行为止；服务端收到 body 之前不会再发别的 */
        char tmp[256];
        size_t k = 0;
        while (k < sizeof(tmp) - 1 && (k < 4 || memcmp(tmp + k - 4, "\r\n\r\n", 4) != 0)) {
            r = recv(fd, tmp + k, 1, 0);
            if (r <= 0)
                goto out;
            k++;
        }
        tmp[k] = '\0';
        c->got_continue = strcmp(tmp, "HTTP/1.1 100 Continue\r\n\r\n") == 0;
    }
    if (!c->with_head && c->body && send_all(fd, c->body, c->body_len) < 0)
        goto out;
    if (c->half_close)
        shutdown(fd, SHUT_WR);
    while (c->n < sizeof(c->resp) - 1 && (r = recv(fd, c->resp + c->n, sizeof(c->resp) - 1 - c->n, 0)) > 0)
        c->n += (size_t)r;
out:
    c->resp[c->n] = '\0';
    close(fd);
    return NULL;
}

/* 起客户端线程，主线程 df_http_poll 直到处理完一个连接 */
static int roundtrip(struct df_http_srv *srv, struct client *c, struct seen *s)
{
    pthread_t th;
    int rc = 0;

    if (pthread_create(&th, NULL, client_main, c) != 0)
        return -1;
    for (int i = 0; i < 200 && rc == 0; i++)
        rc = df_http_poll(srv, 50, handler, s);
    pthread_join(th, NULL);
    return rc;
}

/* 解析响应：状态码、Content-Length 与实际长度一致，body 为 JSON 对象 */
static int parse_resp(const struct client *c, int *status, struct df_jdoc **doc)
{
    const char *hend = strstr(c->resp, "\r\n\r\n"), *cl;
    char err[128];
    size_t blen;

    *doc = NULL;
    if (hend == NULL || sscanf(c->resp, "HTTP/1.1 %d ", status) != 1)
        return -1;
    cl = strstr(c->resp, "Content-Length: ");
    blen = c->n - (size_t)(hend + 4 - c->resp);
    if (cl == NULL || cl > hend || strtoul(cl + 16, NULL, 10) != blen)
        return -1;
    if (strstr(c->resp, "Content-Type: application/json\r\n") == NULL || strstr(c->resp, "Connection: close\r\n") == NULL)
        return -1;
    *doc = df_json_parse(hend + 4, blen, err, sizeof(err));
    return *doc && df_json_root(*doc)->type == DF_JOBJ ? 0 : -1;
}

static struct df_http_srv *listen_any(uint16_t *port)
{
    struct df_err e = {{0}};
    char addr[32];

    for (int i = 0; i < 50; i++) {
        struct df_http_srv *s;
        *port = (uint16_t)(20000 + ((unsigned)getpid() + (unsigned)i * 37) % 10000);
        snprintf(addr, sizeof(addr), "127.0.0.1:%u", *port);
        s = df_http_listen(addr, MAX_BODY, &e);
        if (s)
            return s;
    }
    fprintf(stderr, "  listen failed: %s\n", e.msg);
    return NULL;
}

static void test_listen_errors(void)
{
    struct df_err e = {{0}};
    struct df_http_srv *s, *dup;
    uint16_t port;
    char addr[32];

    CHECK(df_http_listen("nonsense", MAX_BODY, &e) == NULL);
    CHECK(strstr(e.msg, "ip:port") != NULL);
    CHECK(df_http_listen("999.1.1.1:80", MAX_BODY, &e) == NULL);
    CHECK(strstr(e.msg, "bad listen address") != NULL);
    s = listen_any(&port);
    CHECK(s != NULL);
    if (s == NULL)
        return;
    snprintf(addr, sizeof(addr), "127.0.0.1:%u", port);
    dup = df_http_listen(addr, MAX_BODY, &e);
    CHECK(dup == NULL);                                  /* 端口已被占用 */
    df_http_close(dup);
    CHECK_EQ(df_http_poll(s, 0, handler, NULL), 0);      /* 没有连接：超时返回 0 */
    df_http_close(s);
    df_http_close(NULL);
}

static void test_socket(void)
{
    struct df_http_srv *srv;
    struct client *c = calloc(1, sizeof(*c));
    struct seen s;
    struct df_jdoc *doc;
    size_t big = 300 * 1024;
    char *body = malloc(big), head[512];
    int st;
    uint16_t port;

    CHECK(c != NULL && body != NULL);
    srv = listen_any(&port);
    CHECK(srv != NULL);
    if (srv == NULL || c == NULL || body == NULL) {
        free(c);
        free(body);
        df_http_close(srv);
        return;
    }
    for (size_t i = 0; i < big; i++)
        body[i] = (char)('a' + (i * 7 + i / 13) % 26);

    /* 1. 大 body + Expect: 100-continue：客户端等到 100 再发 body */
    snprintf(head, sizeof(head),
             "POST /api/v1/x?commit=1 HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer tok\r\n"
             "Content-Type: application/json\r\nContent-Length: %zu\r\nExpect: 100-continue\r\n\r\n", big);
    memset(&s, 0, sizeof(s));
    s.status = 200;
    c->port = port;
    c->head = head;
    c->body = body;
    c->body_len = big;
    c->wait_continue = 1;
    CHECK_EQ(roundtrip(srv, c, &s), 1);
    CHECK_EQ(c->got_continue, 1);
    CHECK_EQ(s.calls, 1);
    CHECK_STR(s.method, "POST");
    CHECK_STR(s.path, "/api/v1/x");
    CHECK_STR(s.query, "commit=1");
    CHECK_STR(s.auth, "Bearer tok");
    CHECK_EQ(s.body_len, big);
    CHECK(s.sum == csum(body, big));
    CHECK_EQ(s.body_nul, 1);
    CHECK_EQ(parse_resp(c, &st, &doc), 0);
    CHECK_EQ(st, 200);
    CHECK(strncmp(c->resp, "HTTP/1.1 200 OK\r\n", 17) == 0);
    if (doc) {
        CHECK_STR(df_json_str(df_json_root(doc), "path", NULL), "/api/v1/x");
        CHECK_EQ(df_json_int(df_json_root(doc), "len", -1), (long long)big);
        CHECK(df_json_int(df_json_root(doc), "sum", 0) == (int64_t)csum(body, big));
    }
    df_json_free(doc);

    /* 2. body 跟头部一起到达：不发 100 Continue */
    memset(c, 0, sizeof(*c));
    memset(&s, 0, sizeof(s));
    s.status = 200;
    snprintf(head, sizeof(head), "PUT /small HTTP/1.1\r\nContent-Length: 1000\r\nExpect: 100-continue\r\n\r\n");
    c->port = port;
    c->head = head;
    c->body = body;
    c->body_len = 1000;
    c->with_head = 1;
    CHECK_EQ(roundtrip(srv, c, &s), 1);
    CHECK_EQ(s.calls, 1);
    CHECK_EQ(s.body_len, 1000);
    CHECK(s.sum == csum(body, 1000));
    CHECK(strncmp(c->resp, "HTTP/1.1 200 OK\r\n", 17) == 0);
    CHECK_EQ(parse_resp(c, &st, &doc), 0);
    df_json_free(doc);

    /* 3. 处理函数给出的状态码 */
    memset(c, 0, sizeof(*c));
    memset(&s, 0, sizeof(s));
    s.status = 404;
    c->port = port;
    c->head = "GET /nope HTTP/1.1\r\n\r\n";
    CHECK_EQ(roundtrip(srv, c, &s), 1);
    CHECK(strncmp(c->resp, "HTTP/1.1 404 Not Found\r\n", 24) == 0);
    CHECK_EQ(s.body_len, 0);
    CHECK_EQ(s.body_nul, 1);                              /* 空 body 也以 NUL 结尾 */
    CHECK_EQ(parse_resp(c, &st, &doc), 0);
    CHECK_EQ(st, 404);
    df_json_free(doc);

    /* 4. 超过 max_body：不读 body，直接 413，处理函数不调用 */
    memset(c, 0, sizeof(*c));
    memset(&s, 0, sizeof(s));
    snprintf(head, sizeof(head), "POST /big HTTP/1.1\r\nContent-Length: %u\r\n\r\n", MAX_BODY + 1);
    c->port = port;
    c->head = head;
    CHECK_EQ(roundtrip(srv, c, &s), 1);
    CHECK_EQ(s.calls, 0);
    CHECK_EQ(parse_resp(c, &st, &doc), 0);
    CHECK_EQ(st, 413);
    CHECK(doc && df_json_str(df_json_root(doc), "error", NULL) != NULL);
    df_json_free(doc);

    /* 5. 请求行非法 -> 400；6. chunked -> 411 */
    memset(c, 0, sizeof(*c));
    c->port = port;
    c->head = "BROKEN\r\n\r\n";
    CHECK_EQ(roundtrip(srv, c, &s), 1);
    CHECK_EQ(parse_resp(c, &st, &doc), 0);
    CHECK_EQ(st, 400);
    df_json_free(doc);
    memset(c, 0, sizeof(*c));
    c->port = port;
    c->head = "POST /c HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    CHECK_EQ(roundtrip(srv, c, &s), 1);
    CHECK_EQ(parse_resp(c, &st, &doc), 0);
    CHECK_EQ(st, 411);
    df_json_free(doc);
    CHECK_EQ(s.calls, 0);

    /* 7. 头部超过 16KB 还没结束 -> 431 */
    {
        size_t hl = 16384;
        char *h = malloc(hl);
        CHECK(h != NULL);
        if (h) {
            memcpy(h, "GET /", 5);
            memset(h + 5, 'a', hl - 5);
            memset(c, 0, sizeof(*c));
            c->port = port;
            c->head = h;
            c->head_len = hl;
            CHECK_EQ(roundtrip(srv, c, &s), 1);
            CHECK_EQ(parse_resp(c, &st, &doc), 0);
            CHECK_EQ(st, 431);
            df_json_free(doc);
            free(h);
        }
    }

    /* 8. 连上就关：算处理过一个连接，处理函数不调用 */
    memset(c, 0, sizeof(*c));
    c->port = port;
    c->head = "";
    c->half_close = 1;
    CHECK_EQ(roundtrip(srv, c, &s), 1);
    CHECK_EQ(c->n, 0);
    CHECK_EQ(s.calls, 0);

    /* 9. body 没发完就断开：不调用处理函数 */
    memset(c, 0, sizeof(*c));
    c->port = port;
    c->head = "POST /cut HTTP/1.1\r\nContent-Length: 100\r\n\r\n0123456789";
    c->half_close = 1;
    CHECK_EQ(roundtrip(srv, c, &s), 1);
    CHECK_EQ(c->n, 0);
    CHECK_EQ(s.calls, 0);

    df_http_close(srv);
    free(c);
    free(body);
}

/* ---------------- 流式响应 ---------------- */

struct gen {
    unsigned calls, max;       /* 生成 max 段后结束 */
    size_t   chunk;
    int      fail_at;          /* 第几次调用返回 -1（0 表示不出错） */
    int      done_calls, done_ok;
    char    *block;
};

static int gen_fn(void *ctx, struct df_jw *out)
{
    struct gen *g = ctx;

    g->calls++;
    if (g->fail_at && (int)g->calls == g->fail_at)
        return -1;
    CHECK_EQ(out->len, 0);                    /* 每段之前已清空 */
    if (g->calls < g->max) {
        g->block[0] = (char)('a' + g->calls % 26);
        df_jw_raw(out, g->block, g->chunk);
        return 1;
    }
    df_jw_raw(out, "END\n", 4);
    return 0;
}

static void gen_done(void *ctx, int ok)
{
    struct gen *g = ctx;

    g->done_calls++;
    g->done_ok = ok;
}

static void stream_handler(void *ctx, const struct df_http_req *rq, struct df_http_resp *rs)
{
    (void)rq;
    CHECK(rs->stream == NULL && rs->stream_done == NULL);
    rs->status = 200;
    df_jw_raw(&rs->body, "BEGIN\n", 6);
    rs->stream = gen_fn;
    rs->stream_ctx = ctx;
    rs->stream_done = gen_done;
}

/* 读完整个响应（最多 cap 字节）；early 非 0 时读到 early 字节就关闭连接 */
struct sclient {
    uint16_t    port;
    const char *req;
    size_t      early;
    char       *resp;
    size_t      cap, n;
};

static void *sclient_main(void *arg)
{
    struct sclient *c = arg;
    struct sockaddr_in sa;
    struct timeval tv = {.tv_sec = 10};
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ssize_t r;

    if (fd < 0)
        return NULL;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(c->port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || send_all(fd, c->req, strlen(c->req)) < 0)
        goto out;
    while (c->n < c->cap && (r = recv(fd, c->resp + c->n, c->cap - c->n, 0)) > 0) {
        c->n += (size_t)r;
        if (c->early && c->n >= c->early)
            break;
    }
out:
    close(fd);           /* 提前关闭时接收缓冲里还有数据：内核回 RST，服务端下一次写失败 */
    return NULL;
}

static int stream_roundtrip(struct df_http_srv *srv, struct sclient *c, struct gen *g)
{
    pthread_t th;
    int rc = 0;

    if (pthread_create(&th, NULL, sclient_main, c) != 0)
        return -1;
    for (int i = 0; i < 200 && rc == 0; i++)
        rc = df_http_poll(srv, 50, stream_handler, g);
    pthread_join(th, NULL);
    return rc;
}

/* 解 chunked 编码，返回 0 表示格式正确且有结束块 */
static int dechunk(const char *p, size_t n, char *out, size_t *olen)
{
    size_t o = 0;

    for (;;) {
        char *end;
        unsigned long sz = strtoul(p, &end, 16);
        if (end == p || end + 2 > p + n || end[0] != '\r' || end[1] != '\n')
            return -1;
        n -= (size_t)(end + 2 - p);
        p = end + 2;
        if (sz == 0)
            return n == 2 && p[0] == '\r' && p[1] == '\n' ? (*olen = o, 0) : -1;
        if (sz + 2 > n || p[sz] != '\r' || p[sz + 1] != '\n')
            return -1;
        memcpy(out + o, p, sz);
        o += sz;
        p += sz + 2;
        n -= sz + 2;
    }
}

static void test_stream(void)
{
    struct df_http_srv *srv;
    struct sclient c;
    struct gen g;
    size_t cap = 16u << 20, blen = 0;
    char *body = malloc(cap), *dec = malloc(cap);
    const char *hend;
    uint16_t port;

    srv = listen_any(&port);
    CHECK(srv && body && dec);
    if (srv == NULL || body == NULL || dec == NULL)
        goto out;

    /* 1. HTTP/1.1：chunked，首段是处理函数写的内容，最后有结束块 */
    memset(&g, 0, sizeof(g));
    g.max = 40;
    g.chunk = 100000;
    g.block = malloc(g.chunk);
    CHECK(g.block != NULL);
    if (g.block == NULL)
        goto out;
    memset(g.block, 'z', g.chunk);
    memset(&c, 0, sizeof(c));
    c.port = port;
    c.req = "GET /export HTTP/1.1\r\nHost: t\r\n\r\n";
    c.resp = body;
    c.cap = cap;
    CHECK_EQ(stream_roundtrip(srv, &c, &g), 1);
    CHECK_EQ(g.calls, 40);
    CHECK(g.done_calls == 1 && g.done_ok == 1);
    hend = memmem(body, c.n, "\r\n\r\n", 4);
    CHECK(hend != NULL);
    if (hend) {
        CHECK(strncmp(body, "HTTP/1.1 200 OK\r\n", 17) == 0);
        CHECK(memmem(body, (size_t)(hend - body) + 2, "Transfer-Encoding: chunked\r\n", 28) != NULL);
        CHECK(memmem(body, (size_t)(hend - body) + 2, "Content-Length", 14) == NULL);
        CHECK(memmem(body, (size_t)(hend - body) + 2, "Connection: close\r\n", 19) != NULL);
        CHECK_EQ(dechunk(hend + 4, c.n - (size_t)(hend + 4 - body), dec, &blen), 0);
        CHECK_EQ(blen, 6 + 39 * g.chunk + 4);
        CHECK(memcmp(dec, "BEGIN\n", 6) == 0 && memcmp(dec + blen - 4, "END\n", 4) == 0);
        CHECK(dec[6] == 'b' && dec[6 + g.chunk] == 'c' && dec[7] == 'z');
    }

    /* 2. HTTP/1.0：不分块，以关闭连接结束 */
    memset(&c, 0, sizeof(c));
    g.calls = 0;
    g.done_calls = 0;
    g.max = 5;
    c.port = port;
    c.req = "GET /export HTTP/1.0\r\n\r\n";
    c.resp = body;
    c.cap = cap;
    CHECK_EQ(stream_roundtrip(srv, &c, &g), 1);
    CHECK(g.done_calls == 1 && g.done_ok == 1);
    hend = memmem(body, c.n, "\r\n\r\n", 4);
    CHECK(hend != NULL);
    if (hend) {
        CHECK(memmem(body, (size_t)(hend - body) + 2, "Transfer-Encoding", 17) == NULL);
        CHECK_EQ(c.n - (size_t)(hend + 4 - body), 6 + 4 * g.chunk + 4);
    }

    /* 3. 客户端读了一点就断开：服务端写失败后停止生成，done(ok=0)，之后照常服务 */
    memset(&c, 0, sizeof(c));
    g.calls = 0;
    g.done_calls = 0;
    g.max = 2000;                           /* 约 200MB，远大于套接字缓冲 */
    c.port = port;
    c.req = "GET /export HTTP/1.1\r\n\r\n";
    c.resp = body;
    c.cap = cap;
    c.early = 1000;
    CHECK_EQ(stream_roundtrip(srv, &c, &g), 1);
    CHECK(g.done_calls == 1 && g.done_ok == 0);
    CHECK(g.calls < g.max);

    /* 4. 生成函数出错：断开连接，没有结束块 */
    memset(&c, 0, sizeof(c));
    g.calls = 0;
    g.done_calls = 0;
    g.max = 10;
    g.fail_at = 3;
    c.port = port;
    c.req = "GET /export HTTP/1.1\r\n\r\n";
    c.resp = body;
    c.cap = cap;
    CHECK_EQ(stream_roundtrip(srv, &c, &g), 1);
    CHECK(g.done_calls == 1 && g.done_ok == 0);
    hend = memmem(body, c.n, "\r\n\r\n", 4);
    CHECK(hend != NULL);
    if (hend)
        CHECK(dechunk(hend + 4, c.n - (size_t)(hend + 4 - body), dec, &blen) != 0);
    CHECK(c.n > 2 * g.chunk && c.n < 3 * g.chunk + 1000);

    /* 5. 普通请求照常 */
    {
        struct client *cl = calloc(1, sizeof(*cl));
        struct seen s;
        struct df_jdoc *doc;
        int st;

        memset(&s, 0, sizeof(s));
        s.status = 200;
        CHECK(cl != NULL);
        if (cl) {
            cl->port = port;
            cl->head = "GET /after HTTP/1.1\r\n\r\n";
            CHECK_EQ(roundtrip(srv, cl, &s), 1);
            CHECK_EQ(parse_resp(cl, &st, &doc), 0);
            CHECK_EQ(st, 200);
            df_json_free(doc);
            free(cl);
        }
    }
    free(g.block);
out:
    df_http_close(srv);
    free(body);
    free(dec);
}

static void test_http10_flag(void)
{
    struct df_http_req rq;
    size_t cl, hl;
    int ex;

    CHECK_EQ(ph("GET / HTTP/1.0\r\n\r\n", &rq, &cl, &ex, &hl), 0);
    CHECK_EQ(rq.http10, 1);
    CHECK_EQ(ph("GET / HTTP/1.1\r\n\r\n", &rq, &cl, &ex, &hl), 0);
    CHECK_EQ(rq.http10, 0);
    CHECK_EQ(ph("GET / HTTP/1.00\r\n\r\n", &rq, &cl, &ex, &hl), 0);
    CHECK_EQ(rq.http10, 0);
}

int main(void)
{
    static const struct t_case tc[] = {
        {"parse_ok", test_parse_ok},
        {"parse_bad", test_parse_bad},
        {"query", test_query},
        {"listen_errors", test_listen_errors},
        {"socket_roundtrip", test_socket},
        {"http10_flag", test_http10_flag},
        {"stream", test_stream},
    };

    df_log_level = DF_LOG_ERR;
    return t_run(tc, DF_ARRAY_SIZE(tc));
}
