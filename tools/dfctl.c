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
#include <arpa/inet.h>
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

/* 退出前的清理（import 失败时回滚）；执行前先清空，清理过程中再出错就直接退出 */
static void (*die_hook)(void);

static void die(int code, const char *fmt, ...) __attribute__((format(printf, 2, 3), noreturn));
static void die(int code, const char *fmt, ...)
{
    va_list ap;

    fputs("dfctl: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    if (die_hook) {
        void (*h)(void) = die_hook;
        die_hook = NULL;
        h();
    }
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

/* 连接、发送请求、读到响应头；网络或协议错误时退出。调用方读响应体并关闭 c->fd */
static void req_start(struct conn *c, struct resp *r, const char *method, const char *target, const struct body *b)
{
    struct buf hb = {.max = 16384};
    int v6 = strchr(O.host, ':') != NULL, expect, early_close = 0;
    char line[1024];

    memset(c, 0, sizeof(*c));
    c->fd = -1;
    c->deadline = now_ms() + (int64_t)O.timeout_s * 1000;
    if (connect_to(c, O.host, O.port, c->deadline) < 0)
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

    if (send_all(c, hb.p, hb.len) < 0)
        die(EXIT_IO, "send: %s", strerror(errno));
    free(hb.p);

    if (expect) {
        /* 等 100 Continue；服务端直接给最终响应（如 413）时不再发送请求体 */
        int64_t until = now_ms() + EXPECT_WAIT_MS;
        struct pollfd pf = {.fd = c->fd, .events = POLLIN};
        int64_t left = until - now_ms();
        int pr = poll(&pf, 1, left > 0 ? (int)left : 0);

        if (pr > 0) {
            if (read_head(c, r, method, 1) < 0)
                die(EXIT_IO, "bad response: %s", strerror(errno));
            if (r->status >= 200)
                goto have_head;   /* 最终响应（如 413）：不再发送请求体 */
            if (O.verbose)
                fprintf(stderr, "< HTTP %d (continue)\n", r->status);
        }
        /* 收到 100 Continue 或等待超时（RFC 9110 允许直接发送）：发送请求体 */
    }
    if (body_send(c, b) < 0) {
        if (errno != EPIPE && errno != ECONNRESET)
            die(EXIT_IO, "send: %s", strerror(errno));
        early_close = 1;       /* 服务端提前关闭：尽量读出它的错误响应 */
    }
    if (read_head(c, r, method, 0) < 0) {
        if (early_close)
            die(EXIT_IO, "server closed the connection while receiving the request body");
        die(EXIT_IO, "bad response: %s", strerror(errno));
    }
have_head:
    if (O.verbose) {
        fprintf(stderr, "< HTTP %d ", r->status);
        put_sanitized(stderr, r->reason, strlen(r->reason), 64);
        fputc('\n', stderr);
    }
}

/*
 * 执行一个请求，响应体收进 out（最多 out->max 字节，超出返回 -2）。返回 HTTP 状态码；
 * 状态 >= 400 时打印错误（quiet 时不打印）。网络或协议错误时退出。导入等多步命令用。
 */
static int api_call(const char *method, const char *target, const struct body *b, struct buf *out, int quiet)
{
    struct conn c;
    struct resp r;
    int rc;

    req_start(&c, &r, method, target, b);
    out->len = 0;
    out->truncated = 0;
    rc = read_body(&c, &r, sink_buf, out);
    close(c.fd);
    if (rc == -1)
        die(EXIT_IO, "%s %s: reading response: %s", method, target, strerror(errno));
    if (r.status >= 400 && !quiet)
        report_error(&r, out);
    if (rc == -2 || out->truncated)
        return -2;
    return r.status;
}

/* 执行一个请求并输出结果，返回进程退出码 */
static int do_request(const char *method, const char *target, const struct body *b)
{
    struct conn c;
    struct resp r;
    struct buf eb = {.max = ERR_BODY_MAX}, pb = {.max = PRETTY_BODY_MAX};
    struct out_ctx oc = {.last = -1};
    int rc;

    req_start(&c, &r, method, target, b);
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

/* 整个文件读进内存（"-" 为标准输入），最多 max 字节 */
static char *read_small(const char *path, size_t max, size_t *len)
{
    struct buf m = {.max = max};
    static char tmp[IO_CHUNK];
    int fd = strcmp(path, "-") == 0 ? STDIN_FILENO : open(path, O_RDONLY | O_CLOEXEC);

    if (fd < 0)
        die(EXIT_IO, "%s: %s", path, strerror(errno));
    for (;;) {
        ssize_t r = read(fd, tmp, sizeof(tmp));
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0)
            die(EXIT_IO, "%s: read: %s", path, strerror(errno));
        if (r == 0)
            break;
        if (buf_put(&m, tmp, (size_t)r) < 0)
            die(EXIT_IO, "%s: out of memory", path);
        if (m.truncated)
            die(EXIT_IO, "%s: larger than %zu bytes", path, max);
    }
    if (fd != STDIN_FILENO)
        close(fd);
    if (buf_put(&m, "", 0) < 0)
        die(EXIT_IO, "%s: out of memory", path);
    *len = m.len;
    return m.p;
}

static const char *skip_ws(const char *p, const char *end)
{
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
        p++;
    return p;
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

/* ---------------- JSON 值序列化 ---------------- */

static void jv_emit(struct df_jw *w, const struct df_jval *v)
{
    char b[48];

    switch (v->type) {
    case DF_JFALSE: df_jw_bool(w, 0); break;
    case DF_JTRUE: df_jw_bool(w, 1); break;
    case DF_JNUM:
        if (v->is_int) {
            df_jw_int(w, v->inum);
        } else {
            int n = snprintf(b, sizeof(b), "%.17g", v->u.num);
            df_jw_raw(w, b, (size_t)n);
        }
        break;
    case DF_JSTR: df_jw_strn(w, v->u.str, v->n); break;
    case DF_JARR:
        df_jw_arr(w);
        for (uint32_t i = 0; i < v->n; i++)
            jv_emit(w, &v->u.kids[i]);
        df_jw_arr_end(w);
        break;
    case DF_JOBJ:
        df_jw_obj(w);
        for (uint32_t i = 0; i < v->n; i++) {
            df_jw_key(w, v->u.kids[i].key);
            jv_emit(w, &v->u.kids[i]);
        }
        df_jw_obj_end(w);
        break;
    default: df_jw_null(w); break;
    }
}

/* 序列化成新分配的字符串（比较、请求体用） */
static char *jv_text(const struct df_jval *v)
{
    struct df_jw w;
    char *s;

    df_jw_init(&w);
    jv_emit(&w, v);
    if (w.oom || w.buf == NULL)
        die(EXIT_IO, "out of memory");
    s = w.buf;
    return s;
}

/* "a.b.c.d:port" 或 "[v6]:port" */
static void endpoint_arg(const char *s, char *ip, size_t iplen, uint16_t *port)
{
    const char *colon, *h = s;
    size_t hl;
    unsigned char tmp[16];

    if (s[0] == '[') {
        const char *e = strchr(s, ']');
        if (e == NULL || e[1] != ':')
            die(EXIT_USAGE, "bad endpoint '%s' (want ip:port or [ipv6]:port)", s);
        h = s + 1;
        hl = (size_t)(e - h);
        colon = e + 1;
    } else {
        colon = strrchr(s, ':');
        if (colon == NULL || strchr(s, ':') != colon)
            die(EXIT_USAGE, "bad endpoint '%s' (want ip:port or [ipv6]:port)", s);
        hl = (size_t)(colon - s);
    }
    if (hl == 0 || hl >= iplen)
        die(EXIT_USAGE, "bad endpoint '%s'", s);
    memcpy(ip, h, hl);
    ip[hl] = '\0';
    if (inet_pton(s[0] == '[' ? AF_INET6 : AF_INET, ip, tmp) != 1)
        die(EXIT_USAGE, "bad address in '%s'", s);
    *port = (uint16_t)num_arg("port", colon + 1, 0, 65535);
}

/* ---------------- netflow set key=value ---------------- */

static int parse_bool_word(const char *s, int *v)
{
    static const char *const t[] = {"true", "on", "yes", "1"}, *const f[] = {"false", "off", "no", "0"};

    for (size_t i = 0; i < DF_ARRAY_SIZE(t); i++) {
        if (strcasecmp(s, t[i]) == 0)
            return *v = 1, 0;
        if (strcasecmp(s, f[i]) == 0)
            return *v = 0, 0;
    }
    return -1;
}

/* 一个 key=value 写成 JSON 字段（取值范围由 dfwd 按配置文件规则检查） */
static void netflow_kv(struct df_jw *w, const char *kv)
{
    const char *eq = strchr(kv, '=');
    char key[32];
    size_t kl = eq ? (size_t)(eq - kv) : 0;
    const char *v = eq ? eq + 1 : "";
    int bv;

    if (eq == NULL || kl == 0 || kl >= sizeof(key))
        die(EXIT_USAGE, "netflow set: expected key=value, got '%s'", kv);
    memcpy(key, kv, kl);
    key[kl] = '\0';
    df_jw_key(w, key);
    if (strcmp(key, "enabled") == 0) {
        if (parse_bool_word(v, &bv) < 0)
            die(EXIT_USAGE, "netflow set: enabled must be true or false");
        df_jw_bool(w, bv);
    } else if (strcmp(key, "version") == 0) {
        if (strcasecmp(v, "ipfix") == 0)
            df_jw_str(w, "ipfix");
        else
            df_jw_uint(w, num_arg("version", v, 0, 255));
    } else if (strcmp(key, "collectors") == 0) {
        /* 逗号分隔的 ip:port，空值表示没有采集器 */
        const char *p = v;
        df_jw_arr(w);
        while (*p) {
            const char *c = strchr(p, ',');
            size_t n = c ? (size_t)(c - p) : strlen(p);
            if (n)
                df_jw_strn(w, p, n);
            p += n + (c != NULL);
        }
        df_jw_arr_end(w);
    } else if (strcmp(key, "active_timeout") == 0 || strcmp(key, "source_id") == 0 ||
               strcmp(key, "template_interval") == 0) {
        df_jw_uint(w, num_arg(key, v, 0, UINT32_MAX));
    } else {
        die(EXIT_USAGE, "netflow set: unknown key '%s' (enabled, version, collectors, active_timeout, source_id, "
            "template_interval)", key);
    }
}

/* ---------------- export ---------------- */

struct file_sink {
    FILE    *f;
    uint64_t bytes, lines;
    char     tail[3];      /* 最后 3 个字节，检查 "]}\n" */
};

static int sink_file(void *ctx, const char *p, size_t n)
{
    struct file_sink *s = ctx;

    if (n == 0)
        return 0;
    if (fwrite(p, 1, n, s->f) != n)
        return -1;
    s->bytes += n;
    for (size_t i = 0; i < n; i++)
        s->lines += p[i] == '\n';
    if (n >= 3) {
        memcpy(s->tail, p + n - 3, 3);
    } else {
        memmove(s->tail, s->tail + n, 3 - n);
        memcpy(s->tail + 3 - n, p, n);
    }
    return 0;
}

/* GET /users/{u}/export 流式写到文件（先写 <file>.part，完整收到后改名）或标准输出 */
static int cmd_export(const char *user, const char *type, const char *out)
{
    struct buf u = {.max = 65536}, eb = {.max = ERR_BODY_MAX};
    struct file_sink fs;
    struct body b;
    struct conn c;
    struct resp r;
    char part[4096];
    int rc, to_file = out && strcmp(out, "-") != 0;

    memset(&b, 0, sizeof(b));
    b.fd = -1;
    memset(&fs, 0, sizeof(fs));
    user_path(&u, user, "/export");
    if (type) {
        int t = df_rule_type_parse(type);
        if (t <= DF_RT_NONE || t >= DF_RT_ATOM)
            die(EXIT_USAGE, "--type must be exact/mask/keyword/host/url/sni/combo");
        url_lit(&u, "?type=");
        url_seg(&u, type);
    }
    if (u.truncated || u.p == NULL)
        die(EXIT_USAGE, "request path too long");
    fs.f = stdout;
    if (to_file) {
        if ((size_t)snprintf(part, sizeof(part), "%s.part", out) >= sizeof(part))
            die(EXIT_USAGE, "output file name too long");
        fs.f = fopen(part, "wb");
        if (fs.f == NULL)
            die(EXIT_IO, "%s: %s", part, strerror(errno));
    }
    req_start(&c, &r, "GET", u.p, &b);
    free(u.p);
    if (r.status >= 400) {
        (void)read_body(&c, &r, sink_buf, &eb);
        report_error(&r, &eb);
        free(eb.p);
        close(c.fd);
        if (to_file) {
            fclose(fs.f);
            unlink(part);
        }
        return EXIT_HTTP;
    }
    rc = read_body(&c, &r, sink_file, &fs);
    close(c.fd);
    if (rc == 0 && (fs.bytes < 3 || memcmp(fs.tail, "]}\n", 3) != 0)) {
        rc = -1;
        errno = EPROTO;
    }
    if (rc == 0 && (fflush(fs.f) != 0 || ferror(fs.f)))
        rc = -2;
    if (to_file) {
        if (fclose(fs.f) != 0 && rc == 0)
            rc = -2;
        if (rc != 0)
            unlink(part);
        else if (rename(part, out) < 0)
            die(EXIT_IO, "rename %s: %s", part, strerror(errno));
    }
    if (rc == -2)
        die(EXIT_IO, "write %s: %s", to_file ? out : "stdout", strerror(errno));
    if (rc < 0)
        die(EXIT_IO, "export incomplete (%" PRIu64 " bytes received): %s", fs.bytes, strerror(errno));
    if (to_file) {
        struct df_jw w;
        df_jw_init(&w);
        df_jw_obj(&w);
        df_jw_kstr(&w, "file", out);
        df_jw_kuint(&w, "bytes", fs.bytes);
        df_jw_kuint(&w, "rules", fs.lines >= 3 ? fs.lines - 3 : 0);
        df_jw_obj_end(&w);
        if (w.buf)
            puts(w.buf);
        df_jw_free(&w);
    }
    return 0;
}

/* ---------------- import ---------------- */

#define IMP_LINE_MAX    ((size_t)16 << 20)     /* 一条规则一行，单行上限 */
#define IMP_WHOLE_MAX   ((size_t)256 << 20)    /* 非逐行格式的文件整体解析，大小上限 */
#define IMP_DEL_BATCH   10000u

struct imp {
    const char *user;
    char       *base;            /* /api/v1/users/<u>（已编码） */
    unsigned    batch;
    int         no_commit;
    struct buf  resp;            /* 响应体 */
    struct buf  req;             /* 正在攒的一批规则 {"rules":[...]} */
    unsigned    nreq;            /* 这一批的规则数 */
    uint32_t   *bx;              /* 这一批里的精确规则号 */
    unsigned    nbx;
    uint32_t   *xids;            /* 已经提交成功（立即生效）的精确规则号，失败时删除 */
    size_t      nx, capx;
    char       *old_config;      /* 导入前的用户配置，失败时恢复 */
    int         config_changed;
    uint64_t    rules, batches, line;
    unsigned    encaps_created;
    int64_t     t0;
};

static struct imp IMP;

static char *imp_url(const char *rest)
{
    struct buf u = {.max = 65536};

    url_lit(&u, IMP.base);
    url_lit(&u, rest);
    if (u.truncated || u.p == NULL)
        die(EXIT_USAGE, "request path too long");
    return u.p;
}

/* 调一个接口，响应体在 IMP.resp；返回状态码（>= 400 时已打印错误） */
static int imp_call(const char *method, const char *rest, const char *body, size_t len)
{
    struct body b;
    char *url = imp_url(rest);
    int st;

    if (body)
        body_mem(&b, body, len);
    else {
        memset(&b, 0, sizeof(b));
        b.fd = -1;
    }
    st = api_call(method, url, &b, &IMP.resp, 0);
    free(url);
    if (st == -2)
        die(EXIT_IO, "%s %s: response too large", method, rest);
    return st;
}

static struct df_jdoc *imp_json(void)
{
    char err[128];
    struct df_jdoc *d = df_json_parse(IMP.resp.p ? IMP.resp.p : "", IMP.resp.len, err, sizeof(err));

    if (d == NULL || df_json_root(d)->type != DF_JOBJ)
        die(EXIT_IO, "bad response from server: %s", err);
    return d;
}

/* 失败时撤销本次导入：回滚暂存的规则、删除已生效的精确规则、恢复用户配置 */
static void imp_undo(void)
{
    size_t del = 0, failed = 0;
    int cfg = 0;

    if (imp_call("POST", "/rollback", NULL, 0) >= 400)
        failed++;
    for (size_t off = 0; off < IMP.nx; off += IMP_DEL_BATCH) {
        size_t n = IMP.nx - off < IMP_DEL_BATCH ? IMP.nx - off : IMP_DEL_BATCH;
        struct df_jw w;

        df_jw_init(&w);
        df_jw_obj(&w);
        df_jw_key(&w, "ids");
        df_jw_arr(&w);
        for (size_t i = 0; i < n; i++)
            df_jw_uint(&w, IMP.xids[off + i]);
        df_jw_arr_end(&w);
        df_jw_obj_end(&w);
        if (w.oom || imp_call("POST", "/rules/delete", w.buf, w.len) >= 400)
            failed++;
        else
            del += n;
        df_jw_free(&w);
    }
    if (IMP.config_changed && IMP.old_config) {
        if (imp_call("PUT", "/config", IMP.old_config, strlen(IMP.old_config)) >= 400)
            failed++;
        else
            cfg = 1;
    }
    fprintf(stderr, "dfctl: import undone: staged rules rolled back, %zu exact rules deleted%s", del,
            cfg ? ", user config restored" : "");
    if (IMP.encaps_created)
        fprintf(stderr, " (%u encap templates created by this import remain: templates cannot be deleted)",
                IMP.encaps_created);
    fputc('\n', stderr);
    if (failed)
        fprintf(stderr, "dfctl: %zu undo steps failed, check the user with 'dfctl user %s'\n", failed, IMP.user);
}

static void imp_fail(int code, const char *fmt, ...) __attribute__((format(printf, 2, 3), noreturn));
static void imp_fail(int code, const char *fmt, ...)
{
    va_list ap;

    fputs("dfctl: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    die_hook = NULL;
    imp_undo();
    exit(code);
}

/* 导入前检查：目标用户没有未提交的修改；保存当前配置；封装模板冲突检查 */
static void imp_check(const struct df_jval *config, const struct df_jval *encaps)
{
    struct df_jdoc *d, *de;
    const struct df_jval *root, *have;
    int64_t pend;

    if (imp_call("GET", "", NULL, 0) >= 400)
        exit(EXIT_HTTP);
    d = imp_json();
    root = df_json_root(d);
    pend = df_json_int(root, "pending", -1);
    if (pend != 0) {
        fprintf(stderr, "dfctl: user %s has %" PRId64 " uncommitted changes; commit or rollback them before importing\n",
                IMP.user, pend);
        exit(EXIT_HTTP);
    }
    if (config) {
        struct df_jw w;
        const struct df_jval *en = df_json_get(root, "enabled"), *da = df_json_get(root, "default_action");

        df_jw_init(&w);
        df_jw_obj(&w);
        if (en) {
            df_jw_key(&w, "enabled");
            jv_emit(&w, en);
        }
        if (da) {
            df_jw_key(&w, "default_action");
            jv_emit(&w, da);
        }
        df_jw_obj_end(&w);
        if (w.oom)
            die(EXIT_IO, "out of memory");
        IMP.old_config = w.buf;
    }
    df_json_free(d);
    if (encaps == NULL || encaps->type != DF_JARR || encaps->n == 0)
        return;
    if (imp_call("GET", "/encaps", NULL, 0) >= 400)
        exit(EXIT_HTTP);
    de = imp_json();
    have = df_json_get(df_json_root(de), "encaps");
    for (uint32_t i = 0; i < encaps->n; i++) {
        const struct df_jval *e = &encaps->u.kids[i];
        const char *name = df_json_str(e, "name", NULL);

        if (e->type != DF_JOBJ || name == NULL)
            die(EXIT_USAGE, "encaps[%u]: needs \"name\"", i);
        for (uint32_t k = 0; have && have->type == DF_JARR && k < have->n; k++) {
            const struct df_jval *h = &have->u.kids[k];
            const char *hn = df_json_str(h, "name", NULL);
            char *f1, *f2;
            int same;

            if (hn == NULL || strcmp(hn, name) != 0)
                continue;
            f1 = df_json_get(e, "fields") ? jv_text(df_json_get(e, "fields")) : strdup("[]");
            f2 = df_json_get(h, "fields") ? jv_text(df_json_get(h, "fields")) : strdup("[]");
            same = f1 && f2 && strcmp(f1, f2) == 0 && df_json_str(e, "hex", NULL) && df_json_str(h, "hex", NULL) &&
                   strcasecmp(df_json_str(e, "hex", ""), df_json_str(h, "hex", "")) == 0;
            free(f1);
            free(f2);
            if (!same) {
                fprintf(stderr, "dfctl: encap template '%s' already exists on user %s with different content "
                        "(templates cannot be changed); nothing was imported\n", name, IMP.user);
                exit(EXIT_HTTP);
            }
            e = NULL;               /* 已存在且相同：不用新建 */
            break;
        }
        if (e) {
            char *t = jv_text(e);
            die_hook = imp_undo;
            if (imp_call("POST", "/encaps", t, strlen(t)) >= 400)
                imp_fail(EXIT_HTTP, "creating encap template '%s' failed", name);
            IMP.encaps_created++;
            free(t);
        }
    }
    df_json_free(de);
}

static void imp_config(const struct df_jval *config)
{
    char *t;

    if (config == NULL)
        return;
    if (config->type != DF_JOBJ)
        imp_fail(EXIT_USAGE, "\"config\" must be an object");
    t = jv_text(config);
    die_hook = imp_undo;
    IMP.config_changed = 1;
    if (imp_call("PUT", "/config", t, strlen(t)) >= 400)
        imp_fail(EXIT_HTTP, "applying the user config failed");
    free(t);
}

/* 发出攒好的一批（不提交）；成功后记下其中的精确规则号 */
static void imp_flush(void)
{
    int st;

    if (IMP.nreq == 0)
        return;
    buf_put(&IMP.req, "]}", 2);
    if (IMP.req.truncated || IMP.req.p == NULL)
        imp_fail(EXIT_IO, "out of memory");
    die_hook = imp_undo;
    st = imp_call("POST", "/rules", IMP.req.p, IMP.req.len);
    if (st >= 400)
        imp_fail(EXIT_HTTP, "batch %" PRIu64 " (rules %" PRIu64 "..%" PRIu64 ", up to input line %" PRIu64 ") rejected",
                 IMP.batches + 1, IMP.rules + 1, IMP.rules + IMP.nreq, IMP.line);
    if (IMP.nx + IMP.nbx > IMP.capx) {
        size_t nc = IMP.capx ? IMP.capx * 2 : 65536;
        uint32_t *nx;
        while (nc < IMP.nx + IMP.nbx)
            nc *= 2;
        nx = realloc(IMP.xids, nc * sizeof(uint32_t));
        if (nx == NULL)
            imp_fail(EXIT_IO, "out of memory");
        IMP.xids = nx;
        IMP.capx = nc;
    }
    memcpy(IMP.xids + IMP.nx, IMP.bx, IMP.nbx * sizeof(uint32_t));
    IMP.nx += IMP.nbx;
    IMP.rules += IMP.nreq;
    IMP.batches++;
    if (O.verbose)
        fprintf(stderr, "dfctl: import: %" PRIu64 " rules sent\n", IMP.rules);
    IMP.nreq = 0;
    IMP.nbx = 0;
    IMP.req.len = 0;
}

/* 一条规则（JSON 对象文本）加入当前批次 */
static void imp_rule(const char *txt, size_t len, const struct df_jval *v)
{
    const char *type = df_json_str(v, "type", "");

    if (v->type != DF_JOBJ)
        imp_fail(EXIT_USAGE, "line %" PRIu64 ": a rule must be a JSON object", IMP.line);
    if (IMP.nreq == 0)
        buf_put(&IMP.req, "{\"rules\":[", 10);
    else
        buf_put(&IMP.req, ",", 1);
    buf_put(&IMP.req, txt, len);
    if (strcmp(type, "exact") == 0) {
        const struct df_jval *id = df_json_get(v, "id");
        uint64_t x = 0;
        if (id && id->type == DF_JNUM && id->is_int && id->inum > 0 && id->inum <= 0xfffffffeLL)
            x = (uint64_t)id->inum;
        else if (id && id->type == DF_JSTR)
            (void)parse_u64_dec(id->u.str, &x);
        if (x == 0 || x > 0xfffffffeu)
            imp_fail(EXIT_USAGE, "line %" PRIu64 ": exact rule without a valid \"id\"", IMP.line);
        IMP.bx[IMP.nbx++] = (uint32_t)x;
    }
    IMP.nreq++;
    if (IMP.nreq >= IMP.batch)
        imp_flush();
}

static void imp_finish(void)
{
    double ms;

    imp_flush();
    if (!IMP.no_commit && imp_call("POST", "/commit", NULL, 0) >= 400)
        imp_fail(EXIT_HTTP, "commit failed");
    die_hook = NULL;
    ms = (double)(now_ms() - IMP.t0);
    {
        struct df_jw w;
        df_jw_init(&w);
        df_jw_obj(&w);
        df_jw_kstr(&w, "user", IMP.user);
        df_jw_kuint(&w, "rules", IMP.rules);
        df_jw_kuint(&w, "exact", IMP.nx);
        df_jw_kuint(&w, "batches", IMP.batches);
        df_jw_kuint(&w, "encaps_created", IMP.encaps_created);
        df_jw_kbool(&w, "config", IMP.config_changed);
        df_jw_kbool(&w, "committed", !IMP.no_commit);
        df_jw_kuint(&w, "ms", (uint64_t)ms);
        df_jw_obj_end(&w);
        if (w.buf)
            puts(w.buf);
        df_jw_free(&w);
    }
}

/* 读一行（去掉行尾 \r\n），返回长度；EOF 返回 -1 */
static ssize_t imp_getline(FILE *f, struct buf *l)
{
    char chunk[65536];

    l->len = 0;
    for (;;) {
        size_t n;
        if (fgets(chunk, sizeof(chunk), f) == NULL) {
            if (ferror(f))
                imp_fail(EXIT_IO, "read error: %s", strerror(errno));
            break;
        }
        n = strlen(chunk);
        if (buf_put(l, chunk, n) < 0 || l->truncated)
            imp_fail(EXIT_IO, "line %" PRIu64 " longer than %zu bytes", IMP.line + 1, l->max);
        if (n && chunk[n - 1] == '\n')
            break;
    }
    if (l->len == 0 && feof(f))
        return -1;
    IMP.line++;
    while (l->len && (l->p[l->len - 1] == '\n' || l->p[l->len - 1] == '\r'))
        l->p[--l->len] = '\0';
    return (ssize_t)l->len;
}

/* 逐行格式：第一行（已读）是对象开头，然后 "rules":[、每行一条规则、最后 ]} */
static void imp_lines(FILE *f, struct buf *l, const struct df_jval *head)
{
    int closed = 0;

    imp_check(df_json_get(head, "config"), df_json_get(head, "encaps"));
    imp_config(df_json_get(head, "config"));
    die_hook = imp_undo;
    while (imp_getline(f, l) >= 0) {
        const char *p = l->p, *end = l->p + l->len;
        struct df_jdoc *d;
        char err[128];

        p = skip_ws(p, end);
        while (end > p && (end[-1] == ' ' || end[-1] == '\t'))
            end--;
        if (p == end)
            continue;
        if (closed)
            imp_fail(EXIT_USAGE, "line %" PRIu64 ": data after the closing ]}", IMP.line);
        if (end - p == 2 && memcmp(p, "]}", 2) == 0) {
            closed = 1;
            continue;
        }
        if (end[-1] == ',')
            end--;
        d = df_json_parse(p, (size_t)(end - p), err, sizeof(err));
        if (d == NULL)
            imp_fail(EXIT_USAGE, "line %" PRIu64 ": %s", IMP.line, err);
        imp_rule(p, (size_t)(end - p), df_json_root(d));
        df_json_free(d);
    }
    if (!closed)
        imp_fail(EXIT_USAGE, "file ends without the closing ]} (truncated export?)");
    imp_finish();
}

/* 其他格式（add 接受的：单个规则、规则数组、{"rules":[...]}，或整体解析的导出文件） */
static void imp_whole(FILE *f, struct buf *all)
{
    static char tmp[IO_CHUNK];
    const struct df_jval *root, *rules = NULL, *config = NULL, *encaps = NULL;
    struct df_jdoc *d;
    char err[128];
    size_t n;

    while ((n = fread(tmp, 1, sizeof(tmp), f)) > 0)
        if (buf_put(all, tmp, n) < 0 || all->truncated)
            die(EXIT_IO, "input larger than %zu bytes: use the line format written by 'dfctl export'", all->max);
    if (ferror(f))
        die(EXIT_IO, "read error: %s", strerror(errno));
    d = df_json_parse(all->p ? all->p : "", all->len, err, sizeof(err));
    if (d == NULL)
        die(EXIT_USAGE, "not an export file and not valid JSON: %s", err);
    root = df_json_root(d);
    if (root->type == DF_JARR) {
        rules = root;
    } else if (root->type == DF_JOBJ && df_json_get(root, "rules")) {
        rules = df_json_get(root, "rules");
        config = df_json_get(root, "config");
        encaps = df_json_get(root, "encaps");
        if (rules->type != DF_JARR)
            die(EXIT_USAGE, "\"rules\" must be an array");
    } else if (root->type != DF_JOBJ) {
        die(EXIT_USAGE, "input must be a rule object, an array of rules or {\"rules\":[...]}");
    }
    imp_check(config, encaps);
    imp_config(config);
    die_hook = imp_undo;
    for (uint32_t i = 0; i < (rules ? rules->n : 1); i++) {
        const struct df_jval *v = rules ? &rules->u.kids[i] : root;
        char *t = jv_text(v);
        IMP.line = i + 1;
        imp_rule(t, strlen(t), v);
        free(t);
    }
    imp_finish();
    df_json_free(d);
}

static int cmd_import(const char *user, const char *file, const char *batch, int no_commit)
{
    struct buf base = {.max = 65536}, line = {.max = IMP_LINE_MAX}, all = {.max = IMP_WHOLE_MAX};
    FILE *f = strcmp(file, "-") == 0 ? stdin : fopen(file, "rb");
    ssize_t n;

    memset(&IMP, 0, sizeof(IMP));
    IMP.user = user;
    IMP.batch = batch ? (unsigned)num_arg("--batch", batch, 1, 1000000) : 5000;
    IMP.no_commit = no_commit;
    IMP.resp.max = (size_t)16 << 20;
    IMP.req.max = SIZE_MAX / 2;
    IMP.t0 = now_ms();
    IMP.bx = malloc(sizeof(uint32_t) * IMP.batch);
    if (IMP.bx == NULL)
        die(EXIT_IO, "out of memory");
    user_path(&base, user, "");
    IMP.base = base.p;
    if (f == NULL)
        die(EXIT_IO, "%s: %s", file, strerror(errno));
    /* 第一个非空行决定格式 */
    while ((n = imp_getline(f, &line)) == 0)
        ;
    if (n > 0) {
        const char *p = skip_ws(line.p, line.p + line.len), *end = line.p + line.len;
        while (end > p && (end[-1] == ' ' || end[-1] == '\t'))
            end--;
        if (end - p > 2 && *p == '{' && end[-1] == ',') {
            /* 导出文件的第一行：把结尾的逗号换成 } 就是一个完整对象 */
            struct buf h = {.max = IMP_LINE_MAX + 2};
            struct df_jdoc *d;
            char err[128];
            buf_put(&h, p, (size_t)(end - p - 1));
            buf_put(&h, "}", 1);
            d = h.p ? df_json_parse(h.p, h.len, err, sizeof(err)) : NULL;
            if (d && strcmp(df_json_str(df_json_root(d), "format", ""), "dfwd-export") == 0) {
                struct buf l2 = {.max = IMP_LINE_MAX};
                while ((n = imp_getline(f, &l2)) == 0)
                    ;
                if (n < 0 || strcmp(skip_ws(l2.p, l2.p + l2.len), "\"rules\":[") != 0)
                    die(EXIT_USAGE, "%s: line %" PRIu64 " should be \"rules\":[", file, IMP.line);
                free(l2.p);
                imp_lines(f, &line, df_json_root(d));
                df_json_free(d);
                free(h.p);
                goto done;
            }
            df_json_free(d);
            free(h.p);
        }
        buf_put(&all, line.p, line.len);
        buf_put(&all, "\n", 1);
    }
    imp_whole(f, &all);
done:
    if (f != stdin)
        fclose(f);
    free(line.p);
    free(all.p);
    free(IMP.base);
    free(IMP.bx);
    free(IMP.xids);
    free(IMP.resp.p);
    free(IMP.req.p);
    free(IMP.old_config);
    return 0;
}

/* ---------------- 命令 ---------------- */

struct cargs {
    const char *pos[256];
    int         npos;
    int         commit, no_commit, tcp, udp;
    const char *type, *offset, *limit, *top, *rule;
    const char *file, *output, *batch, *user, *payload, *host, *sni;
};

/*
 * allowed：允许的选项字母组合（c=--commit t=--type o=--offset l=--limit p=--top r=--rule
 * f=--file O=-o/--output b=--batch n=--no-commit u=--user T=--tcp/--udp P=--payload H=--host S=--sni）
 */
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
        } else if (strcmp(s, "--no-commit") == 0) {
            k = 'n';
        } else if (strcmp(s, "--tcp") == 0 || strcmp(s, "--udp") == 0) {
            k = 'T';
        } else if (strcmp(s, "--file") == 0) {
            k = 'f'; slot = &a->file;
        } else if (strcmp(s, "-o") == 0 || strcmp(s, "--output") == 0) {
            k = 'O'; slot = &a->output;
        } else if (strcmp(s, "--batch") == 0) {
            k = 'b'; slot = &a->batch;
        } else if (strcmp(s, "--user") == 0) {
            k = 'u'; slot = &a->user;
        } else if (strcmp(s, "--payload") == 0) {
            k = 'P'; slot = &a->payload;
        } else if (strcmp(s, "--host") == 0) {
            k = 'H'; slot = &a->host;
        } else if (strcmp(s, "--sni") == 0) {
            k = 'S'; slot = &a->sni;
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
        if (k == 'c' || k == 'n') {
            *(k == 'c' ? &a->commit : &a->no_commit) = 1;
            continue;
        }
        if (k == 'T') {
            if (a->tcp || a->udp)
                die(EXIT_USAGE, "give only one of --tcp and --udp");
            *(strcmp(s, "--tcp") == 0 ? &a->tcp : &a->udp) = 1;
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
          "  update <u> <file.json|-> [--commit]     change rules in place (same id and type)\n"
          "  list <u> [--type T] [--offset N] [--limit N]\n"
          "  get <u> <id>\n"
          "  del <u> <id>... [--commit]\n"
          "  prio <u> <id> <prio> [<id> <prio> ...]  one or more priority changes\n"
          "  prio <u> --file items.json              [{\"id\":..,\"prio\":..}, ...] or {\"items\":[...]}\n"
          "  commit <u> | rollback <u>\n"
          "  stats <u> [ids...] [--top N]\n"
          "  clear-stats <u> [ids...]\n"
          "  dyn <u> [--limit N]\n"
          "  dyn-clear <u> [--rule id]\n"
          "  encap <u> [file.json]                   create a template (no file: list templates)\n"
          "  config <u> <file.json>\n"
          "  export <u> [--type T] [-o file]         published rules, user config and encaps (streamed)\n"
          "  import <u> <file|-> [--batch N] [--no-commit]\n"
          "                                          read an export (line by line) or any 'add' input;\n"
          "                                          on failure: rollback, delete added exact rules\n"
          "  netflow                                 show NetFlow settings\n"
          "  netflow set <file.json> | key=value...  enabled= version=5|9|10|ipfix collectors=ip:port,...\n"
          "                                          active_timeout= source_id= template_interval=\n"
          "  flow <sip> <dip> <sport> <dport> <proto>   look up a flow in the workers' flow tables\n"
          "  flows --top N                           the N largest flows by bytes (N <= 100)\n"
          "  trace <file.json|-> [--user U]          run test packets through a probe worker\n"
          "  trace --tcp|--udp <sip>:<sport> <dip>:<dport> [--payload STR] [--host H] [--sni S] [--user U]\n"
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
    } else if (strcmp(cmd, "update") == 0) {
        parse_cargs(nargs, args, "c", &a);
        need_pos(&a, 2, 2, "update <u> <file.json|-> [--commit]");
        method = "PUT";
        user_path(&u, a.pos[0], a.commit ? "/rules?commit=1" : "/rules");
        body_file(&b, a.pos[1]);
    } else if (strcmp(cmd, "prio") == 0) {
        static const char pu[] = "prio <u> <id> <prio> [<id> <prio> ...] | prio <u> --file items.json";
        parse_cargs(nargs, args, "f", &a);
        if (a.file ? a.npos != 1 : (a.npos < 3 || a.npos % 2 == 0))
            die(EXIT_USAGE, "usage: dfctl %s", pu);
        if (a.npos == 3) {
            /* 单条：PUT /rules/{id}/prio */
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
        } else {
            /* 批量：POST /prio {"items":[...]}，文件可以是数组或 {"items":[...]} */
            method = "POST";
            user_path(&u, a.pos[0], "/prio");
            df_jw_init(&w);
            if (a.file) {
                size_t len;
                char *txt = read_small(a.file, (size_t)64 << 20, &len);
                const char *p = skip_ws(txt, txt + len);
                if (p < txt + len && *p == '[') {
                    df_jw_obj(&w);
                    df_jw_key(&w, "items");
                    df_jw_raw(&w, txt, len);
                    df_jw_obj_end(&w);
                } else if (p < txt + len && *p == '{') {
                    df_jw_raw(&w, txt, len);
                } else {
                    die(EXIT_USAGE, "%s: must be [{\"id\":..,\"prio\":..}, ...] or {\"items\":[...]}", a.file);
                }
                free(txt);
            } else {
                df_jw_obj(&w);
                df_jw_key(&w, "items");
                df_jw_arr(&w);
                for (int k = 1; k + 1 < a.npos; k += 2) {
                    df_jw_obj(&w);
                    df_jw_kuint(&w, "id", num_arg("rule id", a.pos[k], 1, 0xfffffffeu));
                    df_jw_kuint(&w, "prio", num_arg("prio", a.pos[k + 1], 0, DF_PRIO_MAX));
                    df_jw_obj_end(&w);
                }
                df_jw_arr_end(&w);
                df_jw_obj_end(&w);
            }
            if (w.oom)
                die(EXIT_IO, "out of memory");
            body_mem(&b, w.buf, w.len);
        }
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
    } else if (strcmp(cmd, "trace") == 0) {
        static const char tu[] = "trace <file.json|-> [--user U] | trace --tcp|--udp <sip>:<sport> <dip>:<dport> "
                                 "[--payload STR] [--host H] [--sni S] [--user U]";
        parse_cargs(nargs, args, "uTPHS", &a);
        method = "POST";
        if (a.user)
            user_path(&u, a.user, "/trace");
        else
            url_lit(&u, "/api/v1/trace");
        if (a.tcp || a.udp) {
            char ip[2][INET6_ADDRSTRLEN];
            uint16_t port[2];
            if (a.npos != 2 || (a.host != NULL) + (a.sni != NULL) + (a.payload != NULL) > 1)
                die(EXIT_USAGE, "usage: dfctl %s (give at most one of --payload/--host/--sni)", tu);
            if (a.udp && (a.host || a.sni))
                die(EXIT_USAGE, "--host and --sni need --tcp");
            for (int k = 0; k < 2; k++)
                endpoint_arg(a.pos[k], ip[k], sizeof(ip[k]), &port[k]);
            df_jw_init(&w);
            df_jw_obj(&w);
            df_jw_kstr(&w, "sip", ip[0]);
            df_jw_kuint(&w, "sport", port[0]);
            df_jw_kstr(&w, "dip", ip[1]);
            df_jw_kuint(&w, "dport", port[1]);
            df_jw_kstr(&w, "proto", a.tcp ? "tcp" : "udp");
            if (a.payload) {
                struct buf pl = {.max = 65536};
                buf_put(&pl, "str:", 4);
                buf_put(&pl, a.payload, strlen(a.payload));
                if (pl.truncated || pl.p == NULL)
                    die(EXIT_USAGE, "--payload too long");
                df_jw_kstr(&w, "payload", pl.p);
                free(pl.p);
            } else if (a.host) {
                df_jw_key(&w, "http");
                df_jw_obj(&w);
                df_jw_kstr(&w, "host", a.host);
                df_jw_obj_end(&w);
            } else if (a.sni) {
                df_jw_kstr(&w, "tls_sni", a.sni);
            }
            df_jw_obj_end(&w);
            if (w.oom)
                die(EXIT_IO, "out of memory");
            body_mem(&b, w.buf, w.len);
        } else {
            if (a.npos != 1 || a.payload || a.host || a.sni)
                die(EXIT_USAGE, "usage: dfctl %s", tu);
            body_file(&b, a.pos[0]);
        }
    } else if (strcmp(cmd, "flow") == 0) {
        static const char *const keys[] = {"?sip=", "&dip=", "&sport=", "&dport=", "&proto="};
        parse_cargs(nargs, args, "", &a);
        need_pos(&a, 5, 5, "flow <sip> <dip> <sport> <dport> <proto>");
        num_arg("sport", a.pos[2], 0, 65535);
        num_arg("dport", a.pos[3], 0, 65535);
        url_lit(&u, "/api/v1/flows");
        for (int k = 0; k < 5; k++) {
            url_lit(&u, keys[k]);
            url_seg(&u, a.pos[k]);
        }
    } else if (strcmp(cmd, "flows") == 0) {
        parse_cargs(nargs, args, "p", &a);
        need_pos(&a, 0, 0, "flows --top N");
        if (a.top == NULL)
            die(EXIT_USAGE, "usage: dfctl flows --top N");
        num_arg("--top", a.top, 1, 100);
        url_lit(&u, "/api/v1/flows?top=");
        url_lit(&u, a.top);
    } else if (strcmp(cmd, "netflow") == 0) {
        static const char nu[] = "netflow | netflow set <file.json> | netflow set key=value ...";
        parse_cargs(nargs, args, "", &a);
        url_lit(&u, "/api/v1/system/netflow");
        if (a.npos == 0) {
            method = "GET";
        } else if (strcmp(a.pos[0], "set") == 0 && a.npos >= 2) {
            method = "PUT";
            if (a.npos == 2 && strchr(a.pos[1], '=') == NULL) {
                body_file(&b, a.pos[1]);
            } else {
                df_jw_init(&w);
                df_jw_obj(&w);
                for (int k = 1; k < a.npos; k++)
                    netflow_kv(&w, a.pos[k]);
                df_jw_obj_end(&w);
                if (w.oom)
                    die(EXIT_IO, "out of memory");
                body_mem(&b, w.buf, w.len);
            }
        } else {
            die(EXIT_USAGE, "usage: dfctl %s", nu);
        }
    } else if (strcmp(cmd, "export") == 0) {
        parse_cargs(nargs, args, "tO", &a);
        need_pos(&a, 1, 1, "export <u> [--type T] [-o file]");
        return cmd_export(a.pos[0], a.type, a.output);
    } else if (strcmp(cmd, "import") == 0) {
        parse_cargs(nargs, args, "bn", &a);
        need_pos(&a, 2, 2, "import <u> <file|-> [--batch N] [--no-commit]");
        return cmd_import(a.pos[0], a.pos[1], a.batch, a.no_commit);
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
