/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * dfctl：dfwd 管理命令行。自带一个最小 HTTP/1.1 客户端调用 REST 接口（见 src/ctrl/df_api.h）。
 *
 *   dfctl [-s host:port] [-t token] [-T 秒] [--pretty] [-v] <命令> [参数]
 *
 * token 也可以用环境变量 DFCTL_TOKEN。退出码：0 成功，1 HTTP 状态 >= 400，2 用法错误，
 * 3 网络、协议或本地文件错误。响应来自网络，按不可信输入处理：头部长度、行数、
 * Content-Length 和 chunk 大小都有上限检查。
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "common/df_json.h"
#include "common/df_util.h"
#include "ctrl/df_rulejson.h"
#include "rule/df_rule.h"

#define DFCTL_VERSION     "0.2.0"
#define EXIT_HTTP         1
#define EXIT_USAGE        2
#define EXIT_IO           3

#define IO_CHUNK          (64 * 1024)
#define HDR_LINE_MAX      8192
#define HDR_TOTAL_MAX     (64 * 1024)
#define HDR_LINES_MAX     128
#define ERR_BODY_MAX      (64 * 1024)          /* 错误响应只保留前 64KB */
#define PRETTY_BODY_MAX   ((size_t)1 << 30)    /* --pretty 需要整体缓存，最多 1GB */
#define EXPECT_THRESHOLD  (1024 * 1024)        /* 大于 1MB 的请求体先发 Expect: 100-continue */
#define EXPECT_WAIT_MS    1500

struct opts {
    char        host[256];
    char        port[16];
    const char *token;
    int         timeout_s;
    int         pretty;
    int         verbose;
};

/* 请求体：内存或文件（逐块读写） */
struct body {
    int         has;
    const char *mem;
    size_t      len;
    int         fd;       /* >= 0 时从文件读 len 字节 */
    const char *name;     /* 报错用 */
    char       *owned;    /* 需要释放的内存（管道读入的内容） */
};

static struct opts O;

static void die(int code, const char *fmt, ...) __attribute__((format(printf, 2, 3), noreturn));
static void die(int code, const char *fmt, ...)
{
    va_list ap;

    fputs("dfctl: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(code);
}

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* 把不可信文本写到 stderr：控制字符转义，最多 max 字节 */
static void put_sanitized(FILE *f, const char *s, size_t n, size_t max)
{
    for (size_t i = 0; i < n && i < max; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\n' || c == '\t' || (c >= 0x20 && c != 0x7f))
            fputc(c, f);
        else
            fprintf(f, "\\x%02x", c);
    }
    if (n > max)
        fputs("...", f);
}

/* ---------------- 动态缓冲 ---------------- */

struct buf {
    char  *p;
    size_t len, cap, max;
    int    truncated;
};

static int buf_put(struct buf *b, const char *s, size_t n)
{
    if (b->len + n > b->max) {
        b->truncated = 1;
        n = b->max - b->len;
    }
    if (b->len + n + 1 > b->cap) {
        size_t nc = b->cap ? b->cap : 4096;
        char *np;
        while (nc < b->len + n + 1)
            nc *= 2;
        np = realloc(b->p, nc);
        if (np == NULL)
            return -1;
        b->p = np;
        b->cap = nc;
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
    return 0;
}

/* ---------------- 连接与带超时的读写 ---------------- */

struct conn {
    int     fd;
    int64_t deadline;
    char    rb[IO_CHUNK];
    size_t  rpos, rlen;
    int     eof;
};

static int wait_fd(struct conn *c, short ev, int64_t until)
{
    for (;;) {
        struct pollfd pf = {.fd = c->fd, .events = ev};
        int64_t left = until - now_ms();
        int r;

        if (left <= 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        r = poll(&pf, 1, left > INT_MAX ? INT_MAX : (int)left);
        if (r > 0)
            return 0;
        if (r == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (errno != EINTR)
            return -1;
    }
}

static int connect_to(struct conn *c, const char *host, const char *port, int64_t deadline)
{
    struct addrinfo hints, *res = NULL, *ai;
    int rc, last = ECONNREFUSED;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0)
        die(EXIT_IO, "%s:%s: %s", host, port, gai_strerror(rc));
    for (ai = res; ai; ai = ai->ai_next) {
        int fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, ai->ai_protocol);
        int err = 0, one = 1;
        socklen_t el = sizeof(err);
        int64_t until = deadline < now_ms() + 10000 ? deadline : now_ms() + 10000;

        if (fd < 0) {
            last = errno;
            continue;
        }
        c->fd = fd;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) < 0) {
            if (errno != EINPROGRESS || wait_fd(c, POLLOUT, until) < 0 ||
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err != 0) {
                last = err ? err : errno;
                close(fd);
                c->fd = -1;
                continue;
            }
        }
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        freeaddrinfo(res);
        return 0;
    }
    freeaddrinfo(res);
    errno = last;
    return -1;
}

/* 发送全部数据；对端提前关闭时返回 -1（errno = EPIPE/ECONNRESET） */
static int send_all(struct conn *c, const char *p, size_t n)
{
    while (n) {
        ssize_t w = send(c->fd, p, n, MSG_NOSIGNAL);
        if (w > 0) {
            p += w;
            n -= (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR)
            continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (wait_fd(c, POLLOUT, c->deadline) < 0)
                return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

/* 读更多数据到读缓冲（缓冲为空时调用）；返回读到的字节数，0 为 EOF，-1 出错 */
static ssize_t fill(struct conn *c, int64_t until)
{
    c->rpos = c->rlen = 0;
    if (c->eof)
        return 0;
    for (;;) {
        ssize_t r = recv(c->fd, c->rb, sizeof(c->rb), 0);
        if (r > 0) {
            c->rlen = (size_t)r;
            return r;
        }
        if (r == 0) {
            c->eof = 1;
            return 0;
        }
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (wait_fd(c, POLLIN, until) < 0)
                return -1;
            continue;
        }
        return -1;
    }
}

/* 读一行（去掉 CRLF/LF）；行太长或连接中断返回 -1 */
static int get_line(struct conn *c, char *line, size_t cap, size_t *len)
{
    size_t n = 0;

    for (;;) {
        if (c->rpos == c->rlen) {
            ssize_t r = fill(c, c->deadline);
            if (r <= 0) {
                if (r == 0)
                    errno = ECONNRESET;
                return -1;
            }
        }
        while (c->rpos < c->rlen) {
            char ch = c->rb[c->rpos++];
            if (ch == '\n') {
                if (n > 0 && line[n - 1] == '\r')
                    n--;
                line[n] = '\0';
                *len = n;
                return 0;
            }
            if (n + 1 >= cap) {
                errno = EMSGSIZE;
                return -1;
            }
            line[n++] = ch;
        }
    }
}

/* ---------------- 响应解析 ---------------- */

struct resp {
    int      status;
    char     reason[64];
    int      chunked;
    int      has_len;
    uint64_t clen;
    size_t   hdr_bytes;
};

static int parse_u64_dec(const char *s, uint64_t *out)
{
    uint64_t v = 0;

    if (*s == '\0')
        return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9' || v > (UINT64_MAX - 9) / 10)
            return -1;
        v = v * 10 + (uint64_t)(*s - '0');
    }
    *out = v;
    return 0;
}

static char *trim(char *s)
{
    char *e;

    while (*s == ' ' || *s == '\t')
        s++;
    e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t'))
        *--e = '\0';
    return s;
}

/* 读状态行和头部；interim 为 0 时跳过 1xx 中间响应，为 1 时把它返回给调用方 */
static int read_head(struct conn *c, struct resp *r, const char *method, int interim)
{
    char line[HDR_LINE_MAX];
    size_t len;

    for (;;) {
        unsigned nlines = 0;
        const char *p;

        memset(r, 0, sizeof(*r));
        if (get_line(c, line, sizeof(line), &len) < 0)
            return -1;
        r->hdr_bytes += len + 2;
        if (len < 12 || strncmp(line, "HTTP/1.", 7) != 0 || (line[7] != '0' && line[7] != '1') ||
            line[8] != ' ' || line[9] < '1' || line[9] > '5' || line[10] < '0' || line[10] > '9' ||
            line[11] < '0' || line[11] > '9' || (len > 12 && line[12] != ' ')) {
            errno = EPROTO;
            return -1;
        }
        r->status = (line[9] - '0') * 100 + (line[10] - '0') * 10 + (line[11] - '0');
        p = len > 13 ? line + 13 : "";
        {
            size_t rl = strlen(p);
            if (rl >= sizeof(r->reason))
                rl = sizeof(r->reason) - 1;
            memcpy(r->reason, p, rl);
            r->reason[rl] = '\0';
        }
        for (;;) {
            char *colon, *name, *val;

            if (get_line(c, line, sizeof(line), &len) < 0)
                return -1;
            r->hdr_bytes += len + 2;
            if (len == 0)
                break;
            if (++nlines > HDR_LINES_MAX || r->hdr_bytes > HDR_TOTAL_MAX) {
                errno = EMSGSIZE;
                return -1;
            }
            colon = strchr(line, ':');
            if (colon == NULL || colon == line) {
                errno = EPROTO;
                return -1;
            }
            *colon = '\0';
            name = line;
            val = trim(colon + 1);
            if (strcasecmp(name, "content-length") == 0) {
                uint64_t v;
                if (parse_u64_dec(val, &v) < 0 || v > ((uint64_t)1 << 62) ||
                    (r->has_len && v != r->clen)) {
                    errno = EPROTO;
                    return -1;
                }
                r->clen = v;
                r->has_len = 1;
            } else if (strcasecmp(name, "transfer-encoding") == 0) {
                if (strcasecmp(val, "chunked") != 0) {
                    errno = EPROTO;
                    return -1;
                }
                r->chunked = 1;
            }
            if (O.verbose) {
                fputs("< ", stderr);
                put_sanitized(stderr, name, strlen(name), 256);
                fputs(": ", stderr);
                put_sanitized(stderr, val, strlen(val), 1024);
                fputc('\n', stderr);
            }
        }
        if (r->status >= 200 || interim)
            break;
        if (O.verbose)
            fprintf(stderr, "< (interim %d)\n", r->status);
    }
    if (strcmp(method, "HEAD") == 0 || r->status == 204 || r->status == 304) {
        r->has_len = 1;
        r->clen = 0;
        r->chunked = 0;
    }
    if (r->chunked)
        r->has_len = 0;
    return 0;
}

typedef int (*sink_fn)(void *ctx, const char *p, size_t n);

/* 从读缓冲和套接字中读 n 字节交给 sink */
static int read_n(struct conn *c, uint64_t n, sink_fn sink, void *ctx)
{
    while (n) {
        size_t k;

        if (c->rpos == c->rlen) {
            ssize_t r = fill(c, c->deadline);
            if (r <= 0) {
                errno = r == 0 ? ECONNRESET : errno;
                return -1;
            }
        }
        k = c->rlen - c->rpos;
        if (k > n)
            k = (size_t)n;
        if (sink(ctx, c->rb + c->rpos, k) < 0)
            return -2;
        c->rpos += k;
        n -= k;
    }
    return 0;
}

static int read_body(struct conn *c, const struct resp *r, sink_fn sink, void *ctx)
{
    char line[HDR_LINE_MAX];
    size_t len;

    if (r->has_len)
        return read_n(c, r->clen, sink, ctx);
    if (!r->chunked) {
        /* 没有长度：读到连接关闭 */
        for (;;) {
            if (c->rpos == c->rlen) {
                ssize_t n = fill(c, c->deadline);
                if (n == 0)
                    return 0;
                if (n < 0)
                    return -1;
            }
            if (sink(ctx, c->rb + c->rpos, c->rlen - c->rpos) < 0)
                return -2;
            c->rpos = c->rlen;
        }
    }
    for (;;) {
        uint64_t sz = 0;
        unsigned digits = 0;
        const char *p;

        if (get_line(c, line, sizeof(line), &len) < 0)
            return -1;
        for (p = line; *p && *p != ';' && *p != ' ' && *p != '\t'; p++) {
            int h = (*p >= '0' && *p <= '9') ? *p - '0'
                  : (*p >= 'a' && *p <= 'f') ? *p - 'a' + 10
                  : (*p >= 'A' && *p <= 'F') ? *p - 'A' + 10 : -1;
            if (h < 0 || ++digits > 15) {
                errno = EPROTO;
                return -1;
            }
            sz = (sz << 4) | (uint64_t)h;
        }
        if (digits == 0) {
            errno = EPROTO;
            return -1;
        }
        if (sz == 0)
            break;
        if (read_n(c, sz, sink, ctx) < 0)
            return -1;
        if (get_line(c, line, sizeof(line), &len) < 0 || len != 0) {
            errno = EPROTO;
            return -1;
        }
    }
    /* trailer：读到空行，最多 HDR_LINES_MAX 行 */
    for (unsigned i = 0; i < HDR_LINES_MAX; i++) {
        if (get_line(c, line, sizeof(line), &len) < 0)
            return -1;
        if (len == 0)
            return 0;
    }
    errno = EMSGSIZE;
    return -1;
}

/* ---------------- 输出 ---------------- */

struct out_ctx {
    int last;      /* 写出的最后一个字节，-1 表示没写过 */
};

static int sink_stdout(void *ctx, const char *p, size_t n)
{
    struct out_ctx *o = ctx;

    if (n == 0)
        return 0;
    if (fwrite(p, 1, n, stdout) != n)
        return -1;
    o->last = (unsigned char)p[n - 1];
    return 0;
}

static int sink_buf(void *ctx, const char *p, size_t n)
{
    return buf_put(ctx, p, n);
}

static void pp_str(FILE *f, const char *s, size_t n)
{
    fputc('"', f);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"': fputs("\\\"", f); break;
        case '\\': fputs("\\\\", f); break;
        case '\n': fputs("\\n", f); break;
        case '\r': fputs("\\r", f); break;
        case '\t': fputs("\\t", f); break;
        default:
            if (c < 0x20 || c == 0x7f)
                fprintf(f, "\\u%04x", c);
            else
                fputc(c, f);
        }
    }
    fputc('"', f);
}

static void pp_indent(FILE *f, int n)
{
    for (int i = 0; i < n; i++)
        fputs("  ", f);
}

/* 递归深度受 df_json_parse 的嵌套上限（64）约束 */
static void pp_val(FILE *f, const struct df_jval *v, int ind)
{
    switch (v->type) {
    case DF_JNULL: fputs("null", f); break;
    case DF_JTRUE: fputs("true", f); break;
    case DF_JFALSE: fputs("false", f); break;
    case DF_JNUM:
        if (v->is_int) {
            fprintf(f, "%" PRId64, v->inum);
        } else {
            char b[40];
            snprintf(b, sizeof(b), "%.15g", v->u.num);
            if (strtod(b, NULL) != v->u.num)
                snprintf(b, sizeof(b), "%.17g", v->u.num);
            fputs(b, f);
        }
        break;
    case DF_JSTR: pp_str(f, v->u.str, v->n); break;
    case DF_JARR:
    case DF_JOBJ: {
        int obj = v->type == DF_JOBJ;
        if (v->n == 0) {
            fputs(obj ? "{}" : "[]", f);
            break;
        }
        fputs(obj ? "{\n" : "[\n", f);
        for (uint32_t i = 0; i < v->n; i++) {
            const struct df_jval *k = &v->u.kids[i];
            pp_indent(f, ind + 1);
            if (obj) {
                pp_str(f, k->key, strlen(k->key));
                fputs(": ", f);
            }
            pp_val(f, k, ind + 1);
            fputs(i + 1 < v->n ? ",\n" : "\n", f);
        }
        pp_indent(f, ind);
        fputc(obj ? '}' : ']', f);
        break;
    }
    default: break;
    }
}

/* 打印错误响应：优先取 {"error": "..."} */
static void report_error(const struct resp *r, const struct buf *b)
{
    char err[128];
    struct df_jdoc *d = b->len ? df_json_parse(b->p, b->len, err, sizeof(err)) : NULL;
    const char *msg = d ? df_json_str(df_json_root(d), "error", NULL) : NULL;

    fprintf(stderr, "dfctl: HTTP %d ", r->status);
    put_sanitized(stderr, r->reason, strlen(r->reason), 64);
    if (msg) {
        fputs(": ", stderr);
        put_sanitized(stderr, msg, strlen(msg), 2000);
    } else if (b->len) {
        fputs(": ", stderr);
        put_sanitized(stderr, b->p, b->len, 2000);
    }
    fputc('\n', stderr);
    df_json_free(d);
}

/* ---------------- 请求 ---------------- */

static int body_send(struct conn *c, const struct body *b)
{
    static char chunk[IO_CHUNK];
    size_t left = b->len;

    if (!b->has || b->len == 0)
        return 0;
    if (b->fd < 0)
        return send_all(c, b->mem, b->len);
    while (left) {
        ssize_t r = read(b->fd, chunk, left < sizeof(chunk) ? left : sizeof(chunk));
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0)
            die(EXIT_IO, "%s: read: %s", b->name, strerror(errno));
        if (r == 0)
            die(EXIT_IO, "%s: file shrank while sending (%zu bytes missing)", b->name, left);
        if (send_all(c, chunk, (size_t)r) < 0)
            return -1;
        left -= (size_t)r;
    }
    return 0;
}

static int valid_token(const char *t)
{
    for (; *t; t++)
        if ((unsigned char)*t < 0x21 || (unsigned char)*t == 0x7f)
            return 0;
    return 1;
}

/* 执行一个请求并输出结果，返回进程退出码 */
static int do_request(const char *method, const char *target, const struct body *b)
{
    struct conn c;
    struct resp r;
    struct buf hb = {.max = 16384}, eb = {.max = ERR_BODY_MAX}, pb = {.max = PRETTY_BODY_MAX};
    struct out_ctx oc = {.last = -1};
    int v6 = strchr(O.host, ':') != NULL, rc, expect, early_close = 0;
    char line[1024];

    memset(&c, 0, sizeof(c));
    c.fd = -1;
    c.deadline = now_ms() + (int64_t)O.timeout_s * 1000;
    if (connect_to(&c, O.host, O.port, c.deadline) < 0)
        die(EXIT_IO, "connect %s%s%s:%s: %s", v6 ? "[" : "", O.host, v6 ? "]" : "", O.port,
            strerror(errno));

    expect = b->has && b->len > EXPECT_THRESHOLD;
    snprintf(line, sizeof(line), "%s %s HTTP/1.1\r\nHost: %s%s%s:%s\r\n", method, target,
             v6 ? "[" : "", O.host, v6 ? "]" : "", O.port);
    buf_put(&hb, line, strlen(line));
    buf_put(&hb, "User-Agent: dfctl/" DFCTL_VERSION "\r\nAccept: application/json\r\nConnection: close\r\n",
            strlen("User-Agent: dfctl/" DFCTL_VERSION "\r\nAccept: application/json\r\nConnection: close\r\n"));
    if (O.token && O.token[0]) {
        buf_put(&hb, "Authorization: Bearer ", 22);
        buf_put(&hb, O.token, strlen(O.token));
        buf_put(&hb, "\r\n", 2);
    }
    if (b->has) {
        snprintf(line, sizeof(line), "Content-Type: application/json\r\nContent-Length: %zu\r\n", b->len);
        buf_put(&hb, line, strlen(line));
        if (expect)
            buf_put(&hb, "Expect: 100-continue\r\n", 22);
    } else if (strcmp(method, "POST") == 0 || strcmp(method, "PUT") == 0) {
        buf_put(&hb, "Content-Length: 0\r\n", 19);
    }
    buf_put(&hb, "\r\n", 2);
    if (hb.truncated || hb.p == NULL)
        die(EXIT_USAGE, "request header too large");
    if (O.verbose)
        fprintf(stderr, "> %s %s (%s%zu body bytes)\n", method, target, expect ? "expect-100, " : "",
                b->has ? b->len : 0);

    if (send_all(&c, hb.p, hb.len) < 0)
        die(EXIT_IO, "send: %s", strerror(errno));
    free(hb.p);

    if (expect) {
        /* 等 100 Continue；服务端直接给最终响应（如 413）时不再发送请求体 */
        int64_t until = now_ms() + EXPECT_WAIT_MS;
        struct pollfd pf = {.fd = c.fd, .events = POLLIN};
        int64_t left = until - now_ms();
        int pr = poll(&pf, 1, left > 0 ? (int)left : 0);

        if (pr > 0) {
            if (read_head(&c, &r, method, 1) < 0)
                die(EXIT_IO, "bad response: %s", strerror(errno));
            if (r.status >= 200)
                goto have_head;   /* 最终响应（如 413）：不再发送请求体 */
            if (O.verbose)
                fprintf(stderr, "< HTTP %d (continue)\n", r.status);
        }
        /* 收到 100 Continue 或等待超时（RFC 9110 允许直接发送）：发送请求体 */
    }
    if (body_send(&c, b) < 0) {
        if (errno != EPIPE && errno != ECONNRESET)
            die(EXIT_IO, "send: %s", strerror(errno));
        early_close = 1;       /* 服务端提前关闭：尽量读出它的错误响应 */
    }
    if (read_head(&c, &r, method, 0) < 0) {
        if (early_close)
            die(EXIT_IO, "server closed the connection while receiving the request body");
        die(EXIT_IO, "bad response: %s", strerror(errno));
    }
have_head:
    if (O.verbose) {
        fprintf(stderr, "< HTTP %d ", r.status);
        put_sanitized(stderr, r.reason, strlen(r.reason), 64);
        fputc('\n', stderr);
    }
    if (r.status >= 400) {
        /* 错误响应体读不全也照样报告状态码 */
        (void)read_body(&c, &r, sink_buf, &eb);
        report_error(&r, &eb);
        free(eb.p);
        close(c.fd);
        return EXIT_HTTP;
    }
    if (O.pretty) {
        rc = read_body(&c, &r, sink_buf, &pb);
        if (rc == -1)
            die(EXIT_IO, "reading response: %s", strerror(errno));
        if (rc == -2 || pb.truncated)
            die(EXIT_IO, "response larger than %zu bytes; retry without --pretty", PRETTY_BODY_MAX);
        if (pb.len) {
            char err[128];
            struct df_jdoc *d = df_json_parse(pb.p, pb.len, err, sizeof(err));
            if (d) {
                pp_val(stdout, df_json_root(d), 0);
                fputc('\n', stdout);
                df_json_free(d);
            } else {
                fwrite(pb.p, 1, pb.len, stdout);
                if (pb.p[pb.len - 1] != '\n')
                    fputc('\n', stdout);
            }
        }
        free(pb.p);
    } else {
        rc = read_body(&c, &r, sink_stdout, &oc);
        if (rc == -2)
            die(EXIT_IO, "write stdout: %s", strerror(errno));
        if (rc == -1)
            die(EXIT_IO, "reading response: %s", strerror(errno));
        if (oc.last >= 0 && oc.last != '\n')
            fputc('\n', stdout);
    }
    close(c.fd);
    if (fflush(stdout) != 0 || ferror(stdout))
        die(EXIT_IO, "write stdout: %s", strerror(errno));
    return 0;
}

/* ---------------- 请求体来源 ---------------- */

static void body_mem(struct body *b, const char *s, size_t n)
{
    memset(b, 0, sizeof(*b));
    b->has = 1;
    b->mem = s;
    b->len = n;
    b->fd = -1;
    b->name = "request";
}

/* 文件逐块发送；"-" 为标准输入（普通文件同样逐块发送，管道先读入内存） */
static void body_file(struct body *b, const char *path)
{
    struct stat st;
    int fd;

    memset(b, 0, sizeof(*b));
    b->has = 1;
    b->name = path;
    if (strcmp(path, "-") == 0) {
        fd = STDIN_FILENO;
        b->name = "stdin";
    } else {
        fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            die(EXIT_IO, "%s: %s", path, strerror(errno));
    }
    if (fstat(fd, &st) < 0)
        die(EXIT_IO, "%s: %s", b->name, strerror(errno));
    if (S_ISREG(st.st_mode)) {
        off_t pos = lseek(fd, 0, SEEK_CUR);
        if (pos < 0)
            pos = 0;
        b->fd = fd;
        b->len = (size_t)(st.st_size - pos);
        return;
    }
    if (S_ISDIR(st.st_mode))
        die(EXIT_IO, "%s: is a directory", b->name);
    {
        /* 管道：没有长度，服务端不支持 chunked，先整体读入 */
        struct buf m = {.max = SIZE_MAX / 2};
        static char tmp[IO_CHUNK];
        for (;;) {
            ssize_t r = read(fd, tmp, sizeof(tmp));
            if (r < 0 && errno == EINTR)
                continue;
            if (r < 0)
                die(EXIT_IO, "%s: read: %s", b->name, strerror(errno));
            if (r == 0)
                break;
            if (buf_put(&m, tmp, (size_t)r) < 0)
                die(EXIT_IO, "%s: out of memory", b->name);
        }
        b->fd = -1;
        b->mem = m.p ? m.p : "";
        b->len = m.len;
        b->owned = m.p;
    }
}

/* ---------------- URL 拼装 ---------------- */

static void url_seg(struct buf *u, const char *s)
{
    static const char hx[] = "0123456789ABCDEF";

    for (; *s; s++) {
        unsigned char ch = (unsigned char)*s;
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
            ch == '-' || ch == '_' || ch == '.' || ch == '~') {
            buf_put(u, (const char *)&ch, 1);
        } else {
            char e[3] = {'%', hx[ch >> 4], hx[ch & 15]};
            buf_put(u, e, 3);
        }
    }
}

static void url_lit(struct buf *u, const char *s) { buf_put(u, s, strlen(s)); }

static void user_path(struct buf *u, const char *user, const char *rest)
{
    if (user[0] == '\0')
        die(EXIT_USAGE, "user must not be empty");
    url_lit(u, "/api/v1/users/");
    url_seg(u, user);
    url_lit(u, rest);
}

/* ---------------- 参数检查 ---------------- */

static uint64_t num_arg(const char *what, const char *s, uint64_t lo, uint64_t hi)
{
    uint64_t v;

    if (parse_u64_dec(s, &v) < 0 || v < lo || v > hi)
        die(EXIT_USAGE, "%s must be an integer %" PRIu64 "..%" PRIu64 ", got '%s'", what, lo, hi, s);
    return v;
}

static void rule_id_arg(const char *s)
{
    num_arg("rule id", s, 1, 0xfffffffeu);
}

/* ---------------- 命令 ---------------- */

struct cargs {
    const char *pos[256];
    int         npos;
    int         commit;
    const char *type, *offset, *limit, *top, *rule;
};

/* allowed：允许的选项字母组合（c=--commit t=--type o=--offset l=--limit p=--top r=--rule） */
static void parse_cargs(int argc, char **argv, const char *allowed, struct cargs *a)
{
    int only_pos = 0;

    memset(a, 0, sizeof(*a));
    for (int i = 0; i < argc; i++) {
        const char *s = argv[i];
        const char **slot = NULL;
        char k = 0;

        if (!only_pos && strcmp(s, "--") == 0) {
            only_pos = 1;
            continue;
        }
        if (only_pos || s[0] != '-' || s[1] == '\0' || (s[1] >= '0' && s[1] <= '9')) {
            if (a->npos >= (int)DF_ARRAY_SIZE(a->pos))
                die(EXIT_USAGE, "too many arguments");
            a->pos[a->npos++] = s;
            continue;
        }
        if (strcmp(s, "--pretty") == 0 || strcmp(s, "-p") == 0) {
            O.pretty = 1;
            continue;
        }
        if (strcmp(s, "--commit") == 0) {
            k = 'c';
        } else if (strcmp(s, "--type") == 0) {
            k = 't'; slot = &a->type;
        } else if (strcmp(s, "--offset") == 0) {
            k = 'o'; slot = &a->offset;
        } else if (strcmp(s, "--limit") == 0) {
            k = 'l'; slot = &a->limit;
        } else if (strcmp(s, "--top") == 0) {
            k = 'p'; slot = &a->top;
        } else if (strcmp(s, "--rule") == 0) {
            k = 'r'; slot = &a->rule;
        }
        if (k == 0 || strchr(allowed, k) == NULL)
            die(EXIT_USAGE, "unknown option '%s' for this command (see dfctl -h)", s);
        if (k == 'c') {
            a->commit = 1;
            continue;
        }
        if (i + 1 >= argc)
            die(EXIT_USAGE, "option %s needs a value", s);
        *slot = argv[++i];
    }
}

static void need_pos(const struct cargs *a, int lo, int hi, const char *usage)
{
    if (a->npos < lo || (hi >= 0 && a->npos > hi))
        die(EXIT_USAGE, "usage: dfctl %s", usage);
}

static void ids_json(struct df_jw *w, const char *const *ids, int n)
{
    df_jw_init(w);
    df_jw_obj(w);
    df_jw_key(w, "ids");
    df_jw_arr(w);
    for (int i = 0; i < n; i++) {
        rule_id_arg(ids[i]);
        df_jw_uint(w, strtoull(ids[i], NULL, 10));
    }
    df_jw_arr_end(w);
    df_jw_obj_end(w);
    if (w->oom)
        die(EXIT_IO, "out of memory");
}

static void usage(FILE *f)
{
    fputs("usage: dfctl [-s host:port] [-t token] [-T seconds] [--pretty] [-v] <command> [args]\n"
          "\n"
          "  -s host:port   dfwd management address (default 127.0.0.1:8080, IPv6 as [addr]:port)\n"
          "  -t token       bearer token (default: $DFCTL_TOKEN)\n"
          "  -T seconds     request timeout (default 300)\n"
          "  -p, --pretty   re-indent JSON responses\n"
          "  -v             print request/response headers to stderr\n"
          "\n"
          "commands (<u> is a user index or name):\n"
          "  status | workers | users | snapshot\n"
          "  user <u>\n"
          "  add <u> <file.json|-> [--commit]        rule object, array or {\"rules\":[...]}\n"
          "  list <u> [--type T] [--offset N] [--limit N]\n"
          "  get <u> <id>\n"
          "  del <u> <id>... [--commit]\n"
          "  prio <u> <id> <prio>\n"
          "  commit <u> | rollback <u>\n"
          "  stats <u> [ids...] [--top N]\n"
          "  clear-stats <u> [ids...]\n"
          "  dyn <u> [--limit N]\n"
          "  dyn-clear <u> [--rule id]\n"
          "  encap <u> [file.json]                   create a template (no file: list templates)\n"
          "  config <u> <file.json>\n"
          "  raw <METHOD> <path> [body|@file|@-]\n"
          "\n"
          "exit status: 0 ok, 1 HTTP error (>= 400), 2 usage error, 3 network/protocol/file error\n",
          f);
}

static void set_server(const char *s)
{
    const char *host = s, *port = NULL;
    size_t hl;

    if (s[0] == '[') {
        const char *e = strchr(s, ']');
        if (e == NULL)
            die(EXIT_USAGE, "bad server address '%s'", s);
        host = s + 1;
        hl = (size_t)(e - host);
        if (e[1] == ':')
            port = e + 2;
        else if (e[1] != '\0')
            die(EXIT_USAGE, "bad server address '%s'", s);
    } else {
        const char *c = strrchr(s, ':');
        if (c && strchr(s, ':') != c)
            die(EXIT_USAGE, "IPv6 server address must be written as [addr]:port");
        hl = c ? (size_t)(c - s) : strlen(s);
        port = c ? c + 1 : NULL;
    }
    if (hl == 0 || hl >= sizeof(O.host))
        die(EXIT_USAGE, "bad server address '%s'", s);
    memcpy(O.host, host, hl);
    O.host[hl] = '\0';
    if (port) {
        num_arg("port", port, 1, 65535);
        snprintf(O.port, sizeof(O.port), "%s", port);
    }
}

int main(int argc, char **argv)
{
    struct cargs a;
    struct buf u = {.max = 65536};
    struct body b;
    struct df_jw w;
    const char *cmd, *method = "GET";
    int i, nargs;
    char **args;

    memset(&b, 0, sizeof(b));
    b.fd = -1;
    snprintf(O.host, sizeof(O.host), "127.0.0.1");
    snprintf(O.port, sizeof(O.port), "8080");
    O.token = getenv("DFCTL_TOKEN");
    O.timeout_s = 300;

    for (i = 1; i < argc && argv[i][0] == '-' && argv[i][1] != '\0'; i++) {
        const char *s = argv[i];
        if (strcmp(s, "-h") == 0 || strcmp(s, "--help") == 0) {
            usage(stdout);
            return 0;
        } else if (strcmp(s, "-p") == 0 || strcmp(s, "--pretty") == 0) {
            O.pretty = 1;
        } else if (strcmp(s, "-v") == 0 || strcmp(s, "--verbose") == 0) {
            O.verbose = 1;
        } else if ((strcmp(s, "-s") == 0 || strcmp(s, "--server") == 0) && i + 1 < argc) {
            set_server(argv[++i]);
        } else if ((strcmp(s, "-t") == 0 || strcmp(s, "--token") == 0) && i + 1 < argc) {
            O.token = argv[++i];
        } else if ((strcmp(s, "-T") == 0 || strcmp(s, "--timeout") == 0) && i + 1 < argc) {
            O.timeout_s = (int)num_arg("timeout", argv[++i], 1, 86400);
        } else if (strcmp(s, "--") == 0) {
            i++;
            break;
        } else {
            fprintf(stderr, "dfctl: unknown or incomplete option '%s'\n\n", s);
            usage(stderr);
            return EXIT_USAGE;
        }
    }
    if (i >= argc) {
        usage(stderr);
        return EXIT_USAGE;
    }
    if (O.token && !valid_token(O.token))
        die(EXIT_USAGE, "token contains spaces or control characters");
    cmd = argv[i];
    args = argv + i + 1;
    nargs = argc - i - 1;
    memset(&w, 0, sizeof(w));

    if (strcmp(cmd, "status") == 0 || strcmp(cmd, "workers") == 0 || strcmp(cmd, "users") == 0) {
        parse_cargs(nargs, args, "", &a);
        need_pos(&a, 0, 0, cmd);
        url_lit(&u, "/api/v1/");
        url_lit(&u, cmd);
    } else if (strcmp(cmd, "snapshot") == 0) {
        parse_cargs(nargs, args, "", &a);
        need_pos(&a, 0, 0, "snapshot");
        method = "POST";
        url_lit(&u, "/api/v1/snapshot");
    } else if (strcmp(cmd, "user") == 0) {
        parse_cargs(nargs, args, "", &a);
        need_pos(&a, 1, 1, "user <u>");
        user_path(&u, a.pos[0], "");
    } else if (strcmp(cmd, "add") == 0) {
        parse_cargs(nargs, args, "c", &a);
        need_pos(&a, 2, 2, "add <u> <file.json|-> [--commit]");
        method = "POST";
        user_path(&u, a.pos[0], a.commit ? "/rules?commit=1" : "/rules");
        body_file(&b, a.pos[1]);
    } else if (strcmp(cmd, "list") == 0) {
        char sep = '?';
        parse_cargs(nargs, args, "tol", &a);
        need_pos(&a, 1, 1, "list <u> [--type T] [--offset N] [--limit N]");
        user_path(&u, a.pos[0], "/rules");
        if (a.type) {
            int t = df_rule_type_parse(a.type);
            if (t <= DF_RT_NONE || t >= DF_RT_ATOM)
                die(EXIT_USAGE, "--type must be exact/mask/keyword/host/url/sni/combo");
            url_lit(&u, "?type=");
            url_seg(&u, a.type);
            sep = '&';
        }
        if (a.offset) {
            num_arg("--offset", a.offset, 0, UINT32_MAX);
            buf_put(&u, &sep, 1);
            url_lit(&u, "offset=");
            url_lit(&u, a.offset);
            sep = '&';
        }
        if (a.limit) {
            num_arg("--limit", a.limit, 0, UINT32_MAX);
            buf_put(&u, &sep, 1);
            url_lit(&u, "limit=");
            url_lit(&u, a.limit);
        }
    } else if (strcmp(cmd, "get") == 0) {
        parse_cargs(nargs, args, "", &a);
        need_pos(&a, 2, 2, "get <u> <id>");
        rule_id_arg(a.pos[1]);
        user_path(&u, a.pos[0], "/rules/");
        url_lit(&u, a.pos[1]);
    } else if (strcmp(cmd, "del") == 0) {
        parse_cargs(nargs, args, "c", &a);
        need_pos(&a, 2, -1, "del <u> <id>... [--commit]");
        if (a.npos == 2) {
            rule_id_arg(a.pos[1]);
            method = "DELETE";
            user_path(&u, a.pos[0], "/rules/");
            url_lit(&u, a.pos[1]);
            if (a.commit)
                url_lit(&u, "?commit=1");
        } else {
            method = "POST";
            user_path(&u, a.pos[0], a.commit ? "/rules/delete?commit=1" : "/rules/delete");
            ids_json(&w, a.pos + 1, a.npos - 1);
            body_mem(&b, w.buf, w.len);
        }
    } else if (strcmp(cmd, "prio") == 0) {
        parse_cargs(nargs, args, "", &a);
        need_pos(&a, 3, 3, "prio <u> <id> <prio>");
        rule_id_arg(a.pos[1]);
        method = "PUT";
        user_path(&u, a.pos[0], "/rules/");
        url_lit(&u, a.pos[1]);
        url_lit(&u, "/prio");
        df_jw_init(&w);
        df_jw_obj(&w);
        df_jw_kuint(&w, "prio", num_arg("prio", a.pos[2], 0, DF_PRIO_MAX));
        df_jw_obj_end(&w);
        body_mem(&b, w.buf, w.len);
    } else if (strcmp(cmd, "commit") == 0 || strcmp(cmd, "rollback") == 0) {
        parse_cargs(nargs, args, "", &a);
        need_pos(&a, 1, 1, cmd[0] == 'c' ? "commit <u>" : "rollback <u>");
        method = "POST";
        user_path(&u, a.pos[0], cmd[0] == 'c' ? "/commit" : "/rollback");
    } else if (strcmp(cmd, "stats") == 0) {
        parse_cargs(nargs, args, "p", &a);
        need_pos(&a, 1, -1, "stats <u> [ids...] [--top N]");
        user_path(&u, a.pos[0], "/stats");
        if (a.npos > 1 && a.top)
            die(EXIT_USAGE, "stats: give either ids or --top, not both");
        if (a.npos > 1) {
            url_lit(&u, "?ids=");
            for (int k = 1; k < a.npos; k++) {
                rule_id_arg(a.pos[k]);
                if (k > 1)
                    url_lit(&u, ",");
                url_lit(&u, a.pos[k]);
            }
        } else if (a.top) {
            num_arg("--top", a.top, 1, 1000000);
            url_lit(&u, "?top=");
            url_lit(&u, a.top);
        }
    } else if (strcmp(cmd, "clear-stats") == 0) {
        parse_cargs(nargs, args, "", &a);
        need_pos(&a, 1, -1, "clear-stats <u> [ids...]");
        method = "POST";
        user_path(&u, a.pos[0], "/stats/clear");
        if (a.npos > 1) {
            ids_json(&w, a.pos + 1, a.npos - 1);
            body_mem(&b, w.buf, w.len);
        } else {
            body_mem(&b, "{}", 2);
        }
    } else if (strcmp(cmd, "dyn") == 0) {
        parse_cargs(nargs, args, "l", &a);
        need_pos(&a, 1, 1, "dyn <u> [--limit N]");
        user_path(&u, a.pos[0], "/dynamic");
        if (a.limit) {
            num_arg("--limit", a.limit, 0, UINT32_MAX);
            url_lit(&u, "?limit=");
            url_lit(&u, a.limit);
        }
    } else if (strcmp(cmd, "dyn-clear") == 0) {
        parse_cargs(nargs, args, "r", &a);
        need_pos(&a, 1, 1, "dyn-clear <u> [--rule id]");
        method = "DELETE";
        user_path(&u, a.pos[0], "/dynamic");
        if (a.rule) {
            rule_id_arg(a.rule);
            url_lit(&u, "?rule=");
            url_lit(&u, a.rule);
        }
    } else if (strcmp(cmd, "encap") == 0) {
        parse_cargs(nargs, args, "", &a);
        need_pos(&a, 1, 2, "encap <u> [file.json]");
        user_path(&u, a.pos[0], "/encaps");
        if (a.npos == 2) {
            method = "POST";
            body_file(&b, a.pos[1]);
        }
    } else if (strcmp(cmd, "config") == 0) {
        parse_cargs(nargs, args, "", &a);
        need_pos(&a, 2, 2, "config <u> <file.json>");
        method = "PUT";
        user_path(&u, a.pos[0], "/config");
        body_file(&b, a.pos[1]);
    } else if (strcmp(cmd, "raw") == 0) {
        static const char *const methods[] = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"};
        int ok = 0;
        parse_cargs(nargs, args, "", &a);
        need_pos(&a, 2, 3, "raw <METHOD> <path> [body|@file|@-]");
        for (size_t k = 0; k < DF_ARRAY_SIZE(methods); k++)
            if (strcmp(a.pos[0], methods[k]) == 0) {
                method = methods[k];
                ok = 1;
            }
        if (!ok)
            die(EXIT_USAGE, "raw: METHOD must be GET/POST/PUT/DELETE/PATCH/HEAD");
        if (a.pos[1][0] != '/')
            die(EXIT_USAGE, "raw: path must start with '/'");
        for (const char *p = a.pos[1]; *p; p++)
            if ((unsigned char)*p <= 0x20 || (unsigned char)*p == 0x7f)
                die(EXIT_USAGE, "raw: path must not contain spaces or control characters");
        url_lit(&u, a.pos[1]);
        if (a.npos == 3) {
            if (a.pos[2][0] == '@')
                body_file(&b, a.pos[2] + 1);
            else
                body_mem(&b, a.pos[2], strlen(a.pos[2]));
        }
    } else {
        fprintf(stderr, "dfctl: unknown command '%s'\n\n", cmd);
        usage(stderr);
        return EXIT_USAGE;
    }
    if (u.truncated || u.p == NULL)
        die(EXIT_USAGE, "request path too long");
    {
        int rc = do_request(method, u.p, &b);
        free(u.p);
        free(b.owned);
        df_jw_free(&w);
        if (b.fd > STDIN_FILENO)
            close(b.fd);
        return rc;
    }
}
