/* SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "ctrl/df_http.h"

#define HEAD_MAX       16384
#define HEAD_DEADLINE  5     /* 秒：读完请求头的总时限，防止慢客户端长时间占住控制线程 */
#define BODY_MIN_RATE  (1u << 20)   /* 字节/秒：请求体最低速率，时限 = 10 秒 + 长度/速率 */

static double mono_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

struct df_http_srv {
    int    fd;
    size_t max_body;
};

static int parse_port(const char *s, uint16_t *port)
{
    char *end;
    unsigned long v = strtoul(s, &end, 10);

    if (*s == '\0' || *end != '\0' || v == 0 || v > 65535)
        return -1;
    *port = (uint16_t)v;
    return 0;
}

struct df_http_srv *df_http_listen(const char *addr_port, size_t max_body, struct df_err *e)
{
    struct df_http_srv *s = calloc(1, sizeof(*s));
    struct sockaddr_in sa;
    char host[64];
    const char *colon = strrchr(addr_port, ':');
    int one = 1;

    if (s == NULL) {
        DF_ERRF(e, "out of memory");
        return NULL;
    }
    if (colon == NULL || (size_t)(colon - addr_port) >= sizeof(host)) {
        DF_ERRF(e, "listen address must be ip:port");
        free(s);
        return NULL;
    }
    memcpy(host, addr_port, (size_t)(colon - addr_port));
    host[colon - addr_port] = '\0';
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    {
        uint16_t port;
        if (parse_port(colon + 1, &port) < 0) {
            DF_ERRF(e, "bad listen port in '%s'", addr_port);
            free(s);
            return NULL;
        }
        sa.sin_port = htons(port);
    }
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
        DF_ERRF(e, "bad listen address '%s'", host);
        free(s);
        return NULL;
    }
    s->fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s->fd < 0) {
        DF_ERRF(e, "socket: %s", strerror(errno));
        free(s);
        return NULL;
    }
    setsockopt(s->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(s->fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(s->fd, 16) < 0) {
        DF_ERRF(e, "bind/listen %s: %s", addr_port, strerror(errno));
        close(s->fd);
        free(s);
        return NULL;
    }
    fcntl(s->fd, F_SETFL, fcntl(s->fd, F_GETFL) | O_NONBLOCK);
    s->max_body = max_body;
    return s;
}

void df_http_close(struct df_http_srv *s)
{
    if (s == NULL)
        return;
    close(s->fd);
    free(s);
}

/* 套接字写：MSG_NOSIGNAL，客户端断开时返回 -1 而不是收到 SIGPIPE */
static int write_all(int fd, const char *b, size_t n)
{
    while (n) {
        ssize_t w = send(fd, b, n, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        b += w;
        n -= (size_t)w;
    }
    return 0;
}

/* 多段一起写（chunk 头 + 数据 + CRLF 在一个 TCP 段里） */
static int write_iov(int fd, struct iovec *iov, int cnt)
{
    while (cnt > 0) {
        struct msghdr mh;
        ssize_t w;

        memset(&mh, 0, sizeof(mh));
        mh.msg_iov = iov;
        mh.msg_iovlen = (size_t)cnt;
        w = sendmsg(fd, &mh, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        while (cnt > 0 && (size_t)w >= iov->iov_len) {
            w -= (ssize_t)iov->iov_len;
            iov++;
            cnt--;
        }
        if (cnt > 0) {
            iov->iov_base = (char *)iov->iov_base + w;
            iov->iov_len -= (size_t)w;
        }
    }
    return 0;
}

static const char *status_text(int st)
{
    switch (st) {
    case 200: return "OK";
    case 201: return "Created";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 408: return "Request Timeout";
    case 411: return "Length Required";
    case 413: return "Payload Too Large";
    case 431: return "Request Header Fields Too Large";
    case 503: return "Service Unavailable";
    case 504: return "Gateway Timeout";
    case 507: return "Insufficient Storage";
    default: return st >= 500 ? "Internal Server Error" : "Error";
    }
}

static void send_resp(int fd, int status, const char *body, size_t blen)
{
    char h[256];
    int n = snprintf(h, sizeof(h),
                     "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n"
                     "Connection: close\r\n\r\n",
                     status, status_text(status), blen);
    if (write_all(fd, h, (size_t)n) == 0 && blen)
        write_all(fd, body, blen);
}

void df_http_jw_reset(struct df_jw *w)
{
    w->len = 0;
    if (w->buf)
        w->buf[0] = '\0';
    w->depth = 0;
    memset(w->need_comma, 0, sizeof(w->need_comma));
}

static int send_chunk(int fd, int chunked, const char *p, size_t n)
{
    char h[24];
    struct iovec iov[3];

    if (!chunked)
        return write_all(fd, p, n);
    iov[0].iov_base = h;
    iov[0].iov_len = (size_t)snprintf(h, sizeof(h), "%zx\r\n", n);
    iov[1].iov_base = (void *)(uintptr_t)p;
    iov[1].iov_len = n;
    iov[2].iov_base = (void *)(uintptr_t)"\r\n";
    iov[2].iov_len = 2;
    return write_iov(fd, iov, 3);
}

/* 流式响应：见 df_http.h。出错或客户端断开时不发结束块，客户端能看出响应不完整 */
static void send_stream(int fd, const struct df_http_req *rq, struct df_http_resp *rs)
{
    char h[256];
    int chunked = !rq->http10, rc = 1, ok = 0;
    int n = snprintf(h, sizeof(h), "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\n%sConnection: close\r\n\r\n",
                     rs->status, status_text(rs->status), chunked ? "Transfer-Encoding: chunked\r\n" : "");

    if (rs->body.oom || write_all(fd, h, (size_t)n) < 0)
        goto done;
    for (;;) {
        if (rs->body.len && send_chunk(fd, chunked, rs->body.buf, rs->body.len) < 0)
            goto done;
        df_http_jw_reset(&rs->body);
        if (rc == 0)
            break;
        rc = rs->stream(rs->stream_ctx, &rs->body);
        if (rc < 0 || rs->body.oom)
            goto done;
    }
    if (chunked && write_all(fd, "0\r\n\r\n", 5) < 0)
        goto done;
    ok = 1;
done:
    if (rs->stream_done)
        rs->stream_done(rs->stream_ctx, ok);
}

static void send_err(int fd, int status, const char *msg)
{
    char b[300];
    struct df_jw w;

    df_jw_init(&w);
    df_jw_obj(&w);
    df_jw_kstr(&w, "error", msg);
    df_jw_obj_end(&w);
    snprintf(b, sizeof(b), "%s", w.buf ? w.buf : "{}");
    df_jw_free(&w);
    send_resp(fd, status, b, strlen(b));
}

int df_http_parse_head(const char *buf, size_t len, struct df_http_req *rq, size_t *content_len,
                       int *expect_continue, size_t *head_len)
{
    const char *end = NULL, *p, *sp1, *sp2, *line_end, *q;
    size_t mlen, tlen;

    memset(rq, 0, sizeof(*rq));
    *content_len = 0;
    *expect_continue = 0;
    for (size_t i = 0; i + 3 < len; i++)
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            end = buf + i;
            break;
        }
    if (end == NULL)
        return 431;
    *head_len = (size_t)(end - buf) + 4;
    line_end = memchr(buf, '\r', (size_t)(end - buf) + 1);
    if (line_end == NULL)
        return 400;
    sp1 = memchr(buf, ' ', (size_t)(line_end - buf));
    if (sp1 == NULL)
        return 400;
    sp2 = memchr(sp1 + 1, ' ', (size_t)(line_end - sp1 - 1));
    if (sp2 == NULL)
        return 400;
    mlen = (size_t)(sp1 - buf);
    if (mlen == 0 || mlen >= sizeof(rq->method))
        return 400;
    memcpy(rq->method, buf, mlen);
    rq->http10 = line_end - sp2 - 1 == 8 && memcmp(sp2 + 1, "HTTP/1.0", 8) == 0;
    tlen = (size_t)(sp2 - sp1 - 1);
    q = memchr(sp1 + 1, '?', tlen);
    if (q) {
        size_t pl = (size_t)(q - sp1 - 1), ql = tlen - pl - 1;
        if (pl == 0 || pl >= sizeof(rq->path) || ql >= sizeof(rq->query))
            return 400;
        memcpy(rq->path, sp1 + 1, pl);
        memcpy(rq->query, q + 1, ql);
    } else {
        if (tlen == 0 || tlen >= sizeof(rq->path))
            return 400;
        memcpy(rq->path, sp1 + 1, tlen);
    }
    if (rq->path[0] != '/')
        return 400;
    for (const char *c = rq->method; *c; c++)
        if ((unsigned char)*c < 0x21 || (unsigned char)*c >= 0x7f)
            return 400;
    for (const char *c = rq->path; *c; c++)
        if ((unsigned char)*c < 0x21 || (unsigned char)*c >= 0x7f)
            return 400;
    for (const char *c = rq->query; *c; c++)
        if ((unsigned char)*c < 0x21 || (unsigned char)*c >= 0x7f)
            return 400;
    p = line_end + 2;
    while (p < end) {
        const char *le = memchr(p, '\r', (size_t)(end - p) + 1), *colon;
        size_t ll;
        if (le == NULL)
            le = end;
        ll = (size_t)(le - p);
        colon = memchr(p, ':', ll);
        if (colon) {
            const char *v = colon + 1;
            size_t nl = (size_t)(colon - p), vl;
            while (v < le && (*v == ' ' || *v == '\t'))
                v++;
            vl = (size_t)(le - v);
            if (nl == 14 && strncasecmp(p, "content-length", 14) == 0) {
                char num[24];
                char *ep;
                if (vl == 0 || vl >= sizeof(num))
                    return 400;
                memcpy(num, v, vl);
                num[vl] = '\0';
                while (vl > 0 && (num[vl - 1] == ' ' || num[vl - 1] == '\t'))
                    num[--vl] = '\0';
                if (vl == 0 || num[0] < '0' || num[0] > '9')
                    return 400;
                errno = 0;
                *content_len = (size_t)strtoull(num, &ep, 10);
                if (*ep != '\0' || errno == ERANGE)
                    return 400;
            } else if (nl == 13 && strncasecmp(p, "authorization", 13) == 0) {
                if (vl >= sizeof(rq->auth))
                    return 431;
                memcpy(rq->auth, v, vl);
            } else if (nl == 6 && strncasecmp(p, "expect", 6) == 0) {
                *expect_continue = vl >= 3 && strncasecmp(v, "100", 3) == 0;
            } else if (nl == 17 && strncasecmp(p, "transfer-encoding", 17) == 0) {
                return 411;   /* 不支持 chunked */
            }
        }
        p = le + 2;
    }
    return 0;
}

int df_http_poll(struct df_http_srv *s, int timeout_ms, df_http_handler h, void *ctx)
{
    struct pollfd pf = {.fd = s->fd, .events = POLLIN};
    struct df_http_req rq;
    struct df_http_resp rs;
    struct timeval tv = {.tv_sec = 2};
    char *head;
    size_t have = 0, clen = 0, hlen = 0;
    int fd, st = 431, expect = 0, one = 1;
    double deadline;

    if (poll(&pf, 1, timeout_ms) <= 0)
        return 0;
    fd = accept4(s->fd, NULL, NULL, SOCK_CLOEXEC);
    if (fd < 0)
        return errno == EAGAIN || errno == EINTR ? 0 : -1;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    head = malloc(HEAD_MAX);
    if (head == NULL) {
        close(fd);
        return -1;
    }
    /* 读到头部结束 */
    deadline = mono_now() + HEAD_DEADLINE;
    for (;;) {
        ssize_t r;
        if (mono_now() > deadline) {
            send_err(fd, 408, "request header timeout");
            free(head);
            close(fd);
            return 1;
        }
        r = read(fd, head + have, HEAD_MAX - have);
        if (r < 0 && (errno == EAGAIN || errno == EINTR))
            continue;
        if (r <= 0) {
            free(head);
            close(fd);
            return 1;
        }
        have += (size_t)r;
        st = df_http_parse_head(head, have, &rq, &clen, &expect, &hlen);
        if (st != 431 || have == HEAD_MAX)
            break;
    }
    if (st) {
        send_err(fd, st, "bad request");
        free(head);
        close(fd);
        return 1;
    }
    if (clen > s->max_body) {
        send_err(fd, 413, "request body too large");
        free(head);
        close(fd);
        return 1;
    }
    rq.body = malloc(clen + 1);
    if (rq.body == NULL) {
        send_err(fd, 507, "out of memory");
        free(head);
        close(fd);
        return 1;
    }
    rq.body_len = clen;
    {
        size_t got = have - hlen;
        if (got > clen)
            got = clen;
        memcpy(rq.body, head + hlen, got);
        if (expect && got < clen)
            write_all(fd, "HTTP/1.1 100 Continue\r\n\r\n", 25);
        deadline = mono_now() + 10.0 + (double)clen / BODY_MIN_RATE;
        while (got < clen) {
            ssize_t r;
            if (mono_now() > deadline) {
                send_err(fd, 408, "request body timeout");
                free(rq.body);
                free(head);
                close(fd);
                return 1;
            }
            r = read(fd, rq.body + got, clen - got);
            if (r < 0 && (errno == EAGAIN || errno == EINTR))
                continue;
            if (r <= 0) {
                free(rq.body);
                free(head);
                close(fd);
                return 1;
            }
            got += (size_t)r;
        }
        rq.body[clen] = '\0';
    }
    free(head);

    memset(&rs, 0, sizeof(rs));
    rs.status = 200;
    df_jw_init(&rs.body);
    h(ctx, &rq, &rs);
    if (rs.stream)
        send_stream(fd, &rq, &rs);
    else if (rs.body.oom)
        send_err(fd, 507, "out of memory");
    else
        send_resp(fd, rs.status, rs.body.buf ? rs.body.buf : "", rs.body.len);
    df_jw_free(&rs.body);
    free(rq.body);
    close(fd);
    return 1;
}

int df_http_query(const struct df_http_req *rq, const char *key, char *out, size_t outlen)
{
    size_t kl = strlen(key);
    const char *p = rq->query;

    while (*p) {
        const char *amp = strchr(p, '&');
        size_t seg = amp ? (size_t)(amp - p) : strlen(p);
        if (seg > kl && strncmp(p, key, kl) == 0 && p[kl] == '=') {
            size_t vl = seg - kl - 1;
            if (outlen == 0)
                return 1;
            if (vl >= outlen)
                vl = outlen - 1;
            memcpy(out, p + kl + 1, vl);
            out[vl] = '\0';
            return 1;
        }
        if (seg == kl && strncmp(p, key, kl) == 0) {
            if (outlen)
                out[0] = '\0';
            return 1;
        }
        if (!amp)
            break;
        p = amp + 1;
    }
    return 0;
}
