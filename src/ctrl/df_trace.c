/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * 报文命中测试（trace）：按请求构造报文（结构化描述，或直接给十六进制整帧），交给探测 worker 处理，
 * 返回每个报文的解析结果、每个用户的候选规则、胜出规则、动作和输出（或丢弃原因）。
 *
 * 探测 worker（id = worker 数，小流表，tx_fn 截获输出后丢弃）在控制线程上同步运行：
 *   - 不注册 RCU。规则库的发布和旧版本的释放都在控制线程上进行（df_store 的 rcu_sync 也在控制
 *     线程上调用），探测 worker 处理报文时控制线程不可能同时释放它正在读的规则库，单线程下没有
 *     竞争；rte_rcu_qsbr_synchronize 只等已注册的线程，探测 worker 不注册也不会让它等不到。
 *   - Hyperscan scratch 用下标 worker 数（main.c 给 df_store_cfg.nworkers 传 worker 数 + 1）。
 *   - 不更新共享的命中统计，不产生 NetFlow 记录（见 df_worker_cfg.probe）。
 * 每个请求开始前清空探测 worker 的流表，同一请求里的报文共享流状态（TLS 分段、关键字命中后的
 * 动态规则这类多报文场景）。trace 看到的是已发布（数据面生效）的规则，未提交的修改不参与。
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include <rte_mbuf.h>
#include <rte_mempool.h>

#include "ctrl/df_api.h"
#include "dp/df_worker.h"
#include "flow/df_flow.h"

#define TR_MAX_PKTS     16          /* 每个请求最多处理的报文数（TLS 分段算两个） */
#define TR_MAX_LEN      9600        /* 单个报文最大长度 */
#define TR_MAX_PAYLOAD  9000
#define TR_POOL_N       127
#define TR_ROOM         (RTE_PKTMBUF_HEADROOM + 9728)
#define TR_FLOWS        1024
#define TR_SEQ0         1000u       /* 没给 seq 时每个方向的初始序号 */

/* ---------------- 探测 worker ---------------- */

/* 输出截获：追踪记录已经在 output_stage 里写好，这里只释放 */
static uint16_t probe_tx(void *ctx, uint16_t port, struct rte_mbuf **m, uint16_t n)
{
    (void)ctx;
    (void)port;
    rte_pktmbuf_free_bulk(m, n);
    return n;
}

int df_trace_init(struct df_app *a, struct df_err *e)
{
    struct df_worker_cfg wc;

    a->probe_pool = rte_pktmbuf_pool_create("df_probe", TR_POOL_N, 0, (uint16_t)df_mbuf_priv_size(), TR_ROOM,
                                            SOCKET_ID_ANY);
    if (a->probe_pool == NULL) {
        DF_ERRF(e, "trace: mbuf pool create failed");
        return -1;
    }
    memset(&wc, 0, sizeof(wc));
    wc.id = a->nworkers;                 /* Hyperscan scratch 下标：真实 worker 之后的那一个 */
    wc.socket = SOCKET_ID_ANY;
    wc.flow_capacity = TR_FLOWS;
    wc.mp = a->probe_pool;
    wc.reasm_bufs = 16;
    wc.tx_fn = probe_tx;
    wc.manual_time = 1;
    wc.probe = 1;
    a->probe = df_worker_create(&a->sh, &wc, e);
    if (a->probe == NULL) {
        rte_mempool_free(a->probe_pool);
        a->probe_pool = NULL;
        return -1;
    }
    return 0;
}

void df_trace_close(struct df_app *a)
{
    df_worker_free(a->probe);
    a->probe = NULL;
    rte_mempool_free(a->probe_pool);
    a->probe_pool = NULL;
}

/* ---------------- 报文描述 ---------------- */

struct hdrs {
    uint8_t  dmac[6], smac[6];
    uint16_t vlan[3];
    unsigned nvlan;
    uint8_t  family;
    uint8_t  sip[16], dip[16];
    uint8_t  proto, ttl;
    uint16_t sport, dport;
};

struct pkt_desc {
    struct hdrs h;
    uint8_t     tcp_flags;
    int         has_flags, has_seq;
    uint32_t    seq, ack;
    uint8_t    *payload;
    size_t      plen;
    size_t      split;          /* TLS ClientHello 第一段的长度，0 表示不分段 */
    int         vxlan;
    uint32_t    vni;
    struct hdrs outer;
    uint16_t    in_port;
    uint8_t    *raw;            /* "hex" 整帧 */
    size_t      rawlen;
};

struct frame {
    uint8_t  data[TR_MAX_LEN];
    uint32_t len;
    uint16_t in_port;
    uint16_t desc;              /* 请求里第几个报文描述 */
    uint8_t  segment;           /* TLS 分段：第几段 */
};

/* 每个方向的下一个 TCP 序号（同一请求里自动接续） */
struct seqent {
    uint8_t  family, sip[16], dip[16];
    uint16_t sport, dport;
    uint32_t next;
};

struct tctx {
    struct df_app  *a;
    struct df_err  *e;
    struct frame   *fr;
    unsigned        nfr;
    struct seqent   seqs[TR_MAX_PKTS];
    unsigned        nseq;
    uint16_t        ip_id;
};

#define TFAIL(...) do { DF_ERRF(t->e, __VA_ARGS__); return -1; } while (0)

static int hexv(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* 十六进制串（允许空格和冒号分隔）解码进 out，最多 max 字节；返回字节数，非法返回 -1 */
static long hex_decode(const char *s, size_t n, uint8_t *out, size_t max)
{
    size_t o = 0;
    int hi = -1;

    for (size_t i = 0; i < n; i++) {
        int v = hexv((unsigned char)s[i]);
        if (v < 0) {
            if ((s[i] == ' ' || s[i] == ':') && hi < 0)
                continue;
            return -1;
        }
        if (hi < 0) {
            hi = v;
            continue;
        }
        if (o == max)
            return -1;
        out[o++] = (uint8_t)(hi << 4 | v);
        hi = -1;
    }
    return hi < 0 ? (long)o : -1;
}

static int jstr_ok(const struct df_jval *v)
{
    return v && v->type == DF_JSTR && strlen(v->u.str) == v->n;
}

static int get_uint(const struct df_jval *v, uint64_t max, uint64_t *out)
{
    char *end;

    if (v == NULL)
        return 0;
    if (v->type == DF_JNUM && v->is_int && v->inum >= 0 && (uint64_t)v->inum <= max) {
        *out = (uint64_t)v->inum;
        return 1;
    }
    if (jstr_ok(v) && v->n > 0) {
        unsigned long long x = strtoull(v->u.str, &end, 0);
        if (*end == '\0' && v->u.str[0] != '-' && x <= max) {
            *out = x;
            return 1;
        }
    }
    return -1;
}

static int parse_mac(const char *s, uint8_t *mac)
{
    for (int i = 0; i < 6; i++) {
        int h = hexv((unsigned char)s[0]), l = h < 0 ? -1 : hexv((unsigned char)s[1]);
        if (h < 0 || l < 0)
            return -1;
        mac[i] = (uint8_t)(h << 4 | l);
        s += 2;
        if (i < 5 && *s != ':' && *s != '-')
            return -1;
        if (i < 5)
            s++;
    }
    return *s == '\0' ? 0 : -1;
}

static int parse_addr(const struct df_jval *v, uint8_t *ip, uint8_t *fam)
{
    if (!jstr_ok(v))
        return -1;
    memset(ip, 0, 16);
    if (strchr(v->u.str, ':')) {
        *fam = DF_AF_V6;
        return inet_pton(AF_INET6, v->u.str, ip) == 1 ? 0 : -1;
    }
    *fam = DF_AF_V4;
    return inet_pton(AF_INET, v->u.str, ip) == 1 ? 0 : -1;
}

/* 对象只能含 allowed 中的键 */
static int keys_ok(struct tctx *t, const struct df_jval *o, const char *what, const char *const *allowed)
{
    for (uint32_t i = 0; i < o->n; i++) {
        const char *k = o->u.kids[i].key;
        int ok = 0;
        for (unsigned j = 0; allowed[j] && !ok; j++)
            ok = strcmp(k, allowed[j]) == 0;
        for (uint32_t j = 0; j < i && ok; j++)
            if (strcmp(o->u.kids[j].key, k) == 0)
                TFAIL("%s: duplicate field '%.40s'", what, k);
        if (!ok)
            TFAIL("%s: unknown field '%.40s'", what, k);
    }
    return 0;
}

/* "str:文本" 或 "hex:十六进制" */
static int parse_payload(struct tctx *t, const struct df_jval *v, const char *what, struct pkt_desc *d)
{
    long n;

    if (v == NULL || v->type != DF_JSTR || v->n < 4)
        TFAIL("%s must be \"str:...\" or \"hex:...\"", what);
    d->payload = malloc(TR_MAX_PAYLOAD);
    if (d->payload == NULL)
        TFAIL("out of memory");
    if (strncmp(v->u.str, "str:", 4) == 0) {
        if (v->n - 4 > TR_MAX_PAYLOAD)
            TFAIL("%s longer than %u bytes", what, TR_MAX_PAYLOAD);
        memcpy(d->payload, v->u.str + 4, v->n - 4);
        d->plen = v->n - 4;
        return 0;
    }
    if (strncmp(v->u.str, "hex:", 4) == 0) {
        n = hex_decode(v->u.str + 4, v->n - 4, d->payload, TR_MAX_PAYLOAD);
        if (n < 0)
            TFAIL("%s: bad hex or longer than %u bytes", what, TR_MAX_PAYLOAD);
        d->plen = (size_t)n;
        return 0;
    }
    TFAIL("%s must start with \"str:\" or \"hex:\"", what);
}

static int tcp_flags_of(const struct df_jval *v, uint8_t *out)
{
    static const char letters[] = "FSRPAUEC";     /* 0x01 .. 0x80 */
    uint64_t n;
    int r = v && v->type == DF_JNUM ? get_uint(v, 255, &n) : -1;

    if (r > 0) {
        *out = (uint8_t)n;
        return 0;
    }
    if (!jstr_ok(v) || v->n == 0)
        return -1;
    if (v->u.str[0] == '0' && (v->u.str[1] == 'x' || v->u.str[1] == 'X')) {
        if (get_uint(v, 255, &n) <= 0)
            return -1;
        *out = (uint8_t)n;
        return 0;
    }
    *out = 0;
    for (const char *p = v->u.str; *p; p++) {
        const char *c = strchr(letters, toupper((unsigned char)*p));
        if (c == NULL)
            return -1;
        *out |= (uint8_t)(1u << (c - letters));
    }
    return 0;
}

static int parse_vlans(struct tctx *t, const struct df_jval *v, struct hdrs *h, const char *what)
{
    if (v == NULL)
        return 0;
    if (v->type != DF_JARR || v->n > 3)
        TFAIL("%s must be an array of at most 3 VLAN ids", what);
    for (uint32_t i = 0; i < v->n; i++) {
        uint64_t id;
        if (get_uint(&v->u.kids[i], 4095, &id) <= 0)
            TFAIL("%s[%u] must be 0..4095", what, i);
        h->vlan[i] = (uint16_t)id;
    }
    h->nvlan = v->n;
    return 0;
}

static int parse_macs(struct tctx *t, const struct df_jval *o, struct hdrs *h, const char *what)
{
    static const uint8_t ds[6] = {0x02, 0, 0, 0, 0, 0x01}, dd[6] = {0x02, 0, 0, 0, 0, 0x02};
    const struct df_jval *sm = df_json_get(o, "smac"), *dm = df_json_get(o, "dmac");

    memcpy(h->smac, ds, 6);
    memcpy(h->dmac, dd, 6);
    if (sm && (!jstr_ok(sm) || parse_mac(sm->u.str, h->smac) < 0))
        TFAIL("%s.smac must look like 02:00:00:00:00:01", what);
    if (dm && (!jstr_ok(dm) || parse_mac(dm->u.str, h->dmac) < 0))
        TFAIL("%s.dmac must look like 02:00:00:00:00:02", what);
    return 0;
}

static int parse_ips(struct tctx *t, const struct df_jval *o, struct hdrs *h, const char *what,
                     const char *dsip, const char *ddip)
{
    const struct df_jval *si = df_json_get(o, "sip"), *di = df_json_get(o, "dip");
    struct df_jval tmp;
    uint8_t f1, f2;

    memset(&tmp, 0, sizeof(tmp));
    tmp.type = DF_JSTR;
    if (si == NULL) {
        tmp.u.str = dsip;
        tmp.n = (uint32_t)strlen(dsip);
        si = &tmp;
    }
    if (parse_addr(si, h->sip, &f1) < 0)
        TFAIL("%s.sip must be an IPv4 or IPv6 address", what);
    if (di == NULL) {
        tmp.u.str = f1 == DF_AF_V6 ? "2001:db8::2" : ddip;
        tmp.n = (uint32_t)strlen(tmp.u.str);
        di = &tmp;
    }
    if (parse_addr(di, h->dip, &f2) < 0)
        TFAIL("%s.dip must be an IPv4 or IPv6 address", what);
    if (f1 != f2)
        TFAIL("%s: sip and dip must be of the same address family", what);
    h->family = f1;
    return 0;
}

static int port_index(struct tctx *t, const struct df_jval *v, uint16_t *out)
{
    const struct df_shared *sh = &t->a->sh;
    uint64_t n;

    if (v == NULL) {
        *out = 0;
        return 0;
    }
    if (jstr_ok(v))
        for (unsigned i = 0; i < sh->nports && i < DF_MAX_PORTS; i++)
            if (memchr(sh->port_name[i], '\0', sizeof(sh->port_name[i])) && strcmp(sh->port_name[i], v->u.str) == 0) {
                *out = (uint16_t)i;
                return 0;
            }
    if (v->type == DF_JNUM && get_uint(v, DF_MAX_PORTS - 1, &n) > 0 && n < sh->nports) {
        *out = (uint16_t)n;
        return 0;
    }
    TFAIL("in_port must be a port name or index");
}

/* HTTP 请求行和头部里不能有空白、控制字符（host、path）或非 token 字符（method） */
static int http_token_ok(const char *s, size_t max, int allow_specials)
{
    size_t n = strlen(s);

    if (n == 0 || n > max)
        return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c >= 0x7f || (!allow_specials && !isalnum(c) && c != '-' && c != '_'))
            return 0;
    }
    return 1;
}

static int build_http(struct tctx *t, const struct df_jval *v, struct pkt_desc *d)
{
    static const char *const keys[] = {"method", "path", "host", NULL};
    const char *m = df_json_str(v, "method", "GET"), *p = df_json_str(v, "path", "/"),
               *h = df_json_str(v, "host", NULL);
    int n;

    if (v->type != DF_JOBJ)
        TFAIL("http must be an object");
    if (keys_ok(t, v, "http", keys) < 0)
        return -1;
    if (h == NULL || !http_token_ok(h, 255, 1))
        TFAIL("http.host: 1..255 printable characters without spaces");
    if (!http_token_ok(m, 16, 0))
        TFAIL("http.method: 1..16 letters");
    if (!http_token_ok(p, 4096, 1) || p[0] != '/')
        TFAIL("http.path must start with '/' and have no spaces");
    d->payload = malloc(TR_MAX_PAYLOAD);
    if (d->payload == NULL)
        TFAIL("out of memory");
    n = snprintf((char *)d->payload, TR_MAX_PAYLOAD,
                 "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: dfwd-trace\r\nAccept: */*\r\n\r\n", m, p, h);
    if (n < 0 || n >= TR_MAX_PAYLOAD)
        TFAIL("http request too long");
    d->plen = (size_t)n;
    return 0;
}

/* TLS 1.2 记录里的 ClientHello，带 server_name 扩展 */
static int build_client_hello(struct tctx *t, const char *sni, struct pkt_desc *d)
{
    size_t sl = strlen(sni);
    uint8_t *p, *rec_len, *hs_len, *ext_len;
    size_t n;

    if (!http_token_ok(sni, 255, 1))
        TFAIL("tls_sni: 1..255 printable characters without spaces");
    d->payload = malloc(TR_MAX_PAYLOAD);
    if (d->payload == NULL)
        TFAIL("out of memory");
    p = d->payload;
    *p++ = 0x16; *p++ = 0x03; *p++ = 0x01;          /* handshake，TLS 1.0 记录版本 */
    rec_len = p; p += 2;
    *p++ = 0x01;                                    /* ClientHello */
    hs_len = p; p += 3;
    *p++ = 0x03; *p++ = 0x03;                       /* TLS 1.2 */
    memset(p, 0x5a, 32); p += 32;                   /* random */
    *p++ = 0;                                       /* session id */
    *p++ = 0; *p++ = 4; *p++ = 0x13; *p++ = 0x01; *p++ = 0xc0; *p++ = 0x2f;   /* cipher suites */
    *p++ = 1; *p++ = 0;                             /* compression: null */
    ext_len = p; p += 2;
    *p++ = 0; *p++ = 0;                             /* server_name */
    df_wr16(p, (uint16_t)(sl + 5)); p += 2;
    df_wr16(p, (uint16_t)(sl + 3)); p += 2;
    *p++ = 0;                                       /* host_name */
    df_wr16(p, (uint16_t)sl); p += 2;
    memcpy(p, sni, sl); p += sl;
    *p++ = 0x00; *p++ = 0x2b; *p++ = 0; *p++ = 3; *p++ = 2; *p++ = 0x03; *p++ = 0x04;   /* supported_versions */
    n = (size_t)(p - ext_len - 2);
    df_wr16(ext_len, (uint16_t)n);
    n = (size_t)(p - hs_len - 3);
    hs_len[0] = (uint8_t)(n >> 16); hs_len[1] = (uint8_t)(n >> 8); hs_len[2] = (uint8_t)n;
    n = (size_t)(p - rec_len - 2);
    df_wr16(rec_len, (uint16_t)n);
    d->plen = (size_t)(p - d->payload);
    return 0;
}

static int parse_vxlan(struct tctx *t, const struct df_jval *v, struct pkt_desc *d)
{
    static const char *const keys[] = {"vni", "sip", "dip", "sport", "dport", "smac", "dmac", "vlan", NULL};
    uint64_t x;
    int r;

    if (v->type != DF_JOBJ)
        TFAIL("vxlan must be an object");
    if (keys_ok(t, v, "vxlan", keys) < 0 || parse_macs(t, v, &d->outer, "vxlan") < 0 ||
        parse_vlans(t, df_json_get(v, "vlan"), &d->outer, "vxlan.vlan") < 0 ||
        parse_ips(t, v, &d->outer, "vxlan", "192.0.2.1", "192.0.2.2") < 0)
        return -1;
    if ((r = get_uint(df_json_get(v, "vni"), 0xffffff, &x)) < 0)
        TFAIL("vxlan.vni must be 0..16777215");
    d->vni = r > 0 ? (uint32_t)x : 1;
    d->outer.sport = 49152;
    d->outer.dport = t->a->sh.pcfg.n_vxlan_port ? t->a->sh.pcfg.vxlan_port[0] : 4789;
    if ((r = get_uint(df_json_get(v, "sport"), 65535, &x)) < 0)
        TFAIL("vxlan.sport must be 0..65535");
    if (r > 0)
        d->outer.sport = (uint16_t)x;
    if ((r = get_uint(df_json_get(v, "dport"), 65535, &x)) < 0)
        TFAIL("vxlan.dport must be 0..65535");
    if (r > 0)
        d->outer.dport = (uint16_t)x;
    d->outer.proto = 17;
    d->outer.ttl = 64;
    d->vxlan = 1;
    return 0;
}

static void desc_free(struct pkt_desc *d)
{
    free(d->payload);
    free(d->raw);
    memset(d, 0, sizeof(*d));
}

static int parse_desc(struct tctx *t, const struct df_jval *v, unsigned idx, struct pkt_desc *d)
{
    static const char *const keys[] = {"hex", "in_port", "smac", "dmac", "vlan", "sip", "dip", "proto", "sport",
                                       "dport", "tcp_flags", "seq", "ack", "ttl", "payload", "http", "tls_sni",
                                       "tls_split", "vxlan", NULL};
    static const char *const raw_keys[] = {"hex", "in_port", NULL};
    const struct df_jval *x;
    char what[32];
    uint64_t n;
    int r, nbody;

    memset(d, 0, sizeof(*d));
    snprintf(what, sizeof(what), "packets[%u]", idx);
    if (v->type != DF_JOBJ)
        TFAIL("%s must be an object", what);
    if ((x = df_json_get(v, "hex")) != NULL) {
        long len;
        if (keys_ok(t, v, what, raw_keys) < 0 || port_index(t, df_json_get(v, "in_port"), &d->in_port) < 0)
            return -1;
        if (!jstr_ok(x))
            TFAIL("%s.hex must be a string", what);
        d->raw = malloc(TR_MAX_LEN);
        if (d->raw == NULL)
            TFAIL("out of memory");
        len = hex_decode(x->u.str, x->n, d->raw, TR_MAX_LEN);
        if (len <= 0)
            TFAIL("%s.hex: 1..%u bytes of hex", what, TR_MAX_LEN);
        d->rawlen = (size_t)len;
        return 0;
    }
    if (keys_ok(t, v, what, keys) < 0 || port_index(t, df_json_get(v, "in_port"), &d->in_port) < 0 ||
        parse_macs(t, v, &d->h, what) < 0 || parse_vlans(t, df_json_get(v, "vlan"), &d->h, "vlan") < 0 ||
        parse_ips(t, v, &d->h, what, "10.0.0.1", "10.0.0.2") < 0)
        return -1;
    nbody = (df_json_get(v, "payload") != NULL) + (df_json_get(v, "http") != NULL) +
            (df_json_get(v, "tls_sni") != NULL);
    if (nbody > 1)
        TFAIL("%s: give only one of payload, http and tls_sni", what);
    d->h.proto = 6;
    if ((x = df_json_get(v, "proto")) != NULL) {
        if (jstr_ok(x) && strcasecmp(x->u.str, "tcp") == 0)
            d->h.proto = 6;
        else if (jstr_ok(x) && strcasecmp(x->u.str, "udp") == 0)
            d->h.proto = 17;
        else if (jstr_ok(x) && strcasecmp(x->u.str, "icmp") == 0)
            d->h.proto = d->h.family == DF_AF_V6 ? 58 : 1;
        else if (get_uint(x, 255, &n) > 0)
            d->h.proto = (uint8_t)n;
        else
            TFAIL("%s.proto must be tcp, udp, icmp or a protocol number", what);
    }
    if ((df_json_get(v, "http") || df_json_get(v, "tls_sni")) && d->h.proto != 6)
        TFAIL("%s: http and tls_sni need proto tcp", what);
    d->h.sport = 12345;
    d->h.dport = df_json_get(v, "tls_sni") ? 443 : 80;
    if ((r = get_uint(df_json_get(v, "sport"), 65535, &n)) < 0)
        TFAIL("%s.sport must be 0..65535", what);
    if (r > 0)
        d->h.sport = (uint16_t)n;
    if ((r = get_uint(df_json_get(v, "dport"), 65535, &n)) < 0)
        TFAIL("%s.dport must be 0..65535", what);
    if (r > 0)
        d->h.dport = (uint16_t)n;
    d->h.ttl = 64;
    if ((r = get_uint(df_json_get(v, "ttl"), 255, &n)) < 0)
        TFAIL("%s.ttl must be 0..255", what);
    if (r > 0)
        d->h.ttl = (uint8_t)n;
    if ((x = df_json_get(v, "tcp_flags")) != NULL) {
        if (tcp_flags_of(x, &d->tcp_flags) < 0)
            TFAIL("%s.tcp_flags: a number, \"0x12\" or letters like \"SA\" (F S R P A U E C)", what);
        d->has_flags = 1;
    }
    if ((r = get_uint(df_json_get(v, "seq"), UINT32_MAX, &n)) < 0)
        TFAIL("%s.seq must be 0..4294967295", what);
    d->has_seq = r > 0;
    d->seq = (uint32_t)n;
    if ((r = get_uint(df_json_get(v, "ack"), UINT32_MAX, &n)) < 0)
        TFAIL("%s.ack must be 0..4294967295", what);
    d->ack = r > 0 ? (uint32_t)n : 0;
    if ((x = df_json_get(v, "payload")) != NULL && parse_payload(t, x, "payload", d) < 0)
        return -1;
    if ((x = df_json_get(v, "http")) != NULL && build_http(t, x, d) < 0)
        return -1;
    if ((x = df_json_get(v, "tls_sni")) != NULL) {
        if (!jstr_ok(x))
            TFAIL("%s.tls_sni must be a string", what);
        if (build_client_hello(t, x->u.str, d) < 0)
            return -1;
    }
    if ((x = df_json_get(v, "tls_split")) != NULL) {
        if (!df_json_get(v, "tls_sni"))
            TFAIL("%s.tls_split needs tls_sni", what);
        if (x->type == DF_JTRUE)
            d->split = d->plen / 2;
        else if (x->type != DF_JFALSE && (get_uint(x, d->plen - 1, &n) <= 0 || n == 0))
            TFAIL("%s.tls_split: true or 1..%zu (bytes in the first segment)", what, d->plen - 1);
        else if (x->type != DF_JFALSE)
            d->split = (size_t)n;
    }
    if ((x = df_json_get(v, "vxlan")) != NULL && parse_vxlan(t, x, d) < 0)
        return -1;
    return 0;
}

/* ---------------- 报文构造 ---------------- */

struct bld {
    uint8_t *b;
    size_t   n, cap;
    int      err;
};

static uint8_t *bput(struct bld *b, size_t n)
{
    uint8_t *p;

    if (b->err || n > b->cap - b->n) {
        b->err = 1;
        return NULL;
    }
    p = b->b + b->n;
    memset(p, 0, n);
    b->n += n;
    return p;
}

static uint32_t csum_add(uint32_t s, const uint8_t *p, size_t n)
{
    size_t i;

    for (i = 0; i + 1 < n; i += 2)
        s += (uint32_t)(p[i] << 8 | p[i + 1]);
    if (i < n)
        s += (uint32_t)p[i] << 8;
    return s;
}

static uint16_t csum_fold(uint32_t s)
{
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

static uint32_t seq_next(struct tctx *t, const struct hdrs *h, uint32_t *given, int has, size_t plen, uint8_t flags)
{
    struct seqent *e = NULL;
    uint32_t seq;

    for (unsigned i = 0; i < t->nseq && e == NULL; i++)
        if (t->seqs[i].family == h->family && memcmp(t->seqs[i].sip, h->sip, 16) == 0 &&
            memcmp(t->seqs[i].dip, h->dip, 16) == 0 && t->seqs[i].sport == h->sport &&
            t->seqs[i].dport == h->dport)
            e = &t->seqs[i];
    if (e == NULL && t->nseq < TR_MAX_PKTS) {
        e = &t->seqs[t->nseq++];
        e->family = h->family;
        memcpy(e->sip, h->sip, 16);
        memcpy(e->dip, h->dip, 16);
        e->sport = h->sport;
        e->dport = h->dport;
        e->next = TR_SEQ0;
    }
    seq = has ? *given : e ? e->next : TR_SEQ0;
    if (e)
        e->next = seq + (uint32_t)plen + ((flags & 0x02) != 0) + ((flags & 0x01) != 0);
    return seq;
}

/* 以太网 [+VLAN] + IPv4/IPv6 + TCP/UDP（其他协议不加四层头）+ 载荷 */
static void build_frame(struct tctx *t, struct bld *b, const struct hdrs *h, uint8_t tcpf, uint32_t seq,
                        uint32_t ack, const uint8_t *pl, size_t plen)
{
    uint16_t et = h->family == DF_AF_V6 ? 0x86dd : 0x0800;
    size_t l4len = h->proto == 6 ? 20 : h->proto == 17 ? 8 : 0, l3off, l4off;
    uint8_t *e = bput(b, 12), *ip, *l4 = NULL;
    uint32_t s;

    if (e == NULL)
        return;
    memcpy(e, h->dmac, 6);
    memcpy(e + 6, h->smac, 6);
    for (unsigned i = 0; i < h->nvlan; i++) {
        uint8_t *v = bput(b, 4);
        if (v == NULL)
            return;
        df_wr16(v, 0x8100);
        df_wr16(v + 2, h->vlan[i] & 0x0fff);
    }
    if ((e = bput(b, 2)) == NULL)
        return;
    df_wr16(e, et);
    l3off = b->n;
    if (h->family == DF_AF_V6) {
        if ((ip = bput(b, 40)) == NULL)
            return;
        ip[0] = 0x60;
        df_wr16(ip + 4, (uint16_t)(l4len + plen));
        ip[6] = h->proto;
        ip[7] = h->ttl;
        memcpy(ip + 8, h->sip, 16);
        memcpy(ip + 24, h->dip, 16);
    } else {
        if ((ip = bput(b, 20)) == NULL)
            return;
        ip[0] = 0x45;
        df_wr16(ip + 2, (uint16_t)(20 + l4len + plen));
        df_wr16(ip + 4, ++t->ip_id);
        ip[8] = h->ttl;
        ip[9] = h->proto;
        memcpy(ip + 12, h->sip, 4);
        memcpy(ip + 16, h->dip, 4);
        df_wr16(ip + 10, csum_fold(csum_add(0, ip, 20)));
    }
    l4off = b->n;
    if (l4len && (l4 = bput(b, l4len)) == NULL)
        return;
    if (plen) {
        uint8_t *p = bput(b, plen);
        if (p == NULL)
            return;
        memcpy(p, pl, plen);
    }
    if (l4 == NULL)
        return;
    df_wr16(l4, h->sport);
    df_wr16(l4 + 2, h->dport);
    if (h->proto == 6) {
        df_wr32(l4 + 4, seq);
        df_wr32(l4 + 8, ack);
        l4[12] = 5 << 4;
        l4[13] = tcpf;
        df_wr16(l4 + 14, 65535);
    } else {
        df_wr16(l4 + 4, (uint16_t)(8 + plen));
    }
    /* 伪首部校验和 */
    {
        unsigned alen = h->family == DF_AF_V6 ? 16 : 4;
        uint8_t ph[4];
        s = csum_add(0, b->b + l3off + (h->family == DF_AF_V6 ? 8 : 12), alen * 2);
        ph[0] = 0;
        ph[1] = h->proto;
        df_wr16(ph + 2, (uint16_t)(l4len + plen));
        s = csum_add(s, ph, 4);
        s = csum_add(s, b->b + l4off, l4len + plen);
        df_wr16(l4 + (h->proto == 6 ? 16 : 6), csum_fold(s) ? csum_fold(s) : (h->proto == 17 ? 0xffff : 0));
    }
}

/* 一个报文描述生成 1 个（TLS 分段时 2 个）帧 */
static int make_frames(struct tctx *t, struct pkt_desc *d, unsigned idx)
{
    unsigned nseg = d->raw ? 1 : d->split ? 2 : 1;

    for (unsigned sgi = 0; sgi < nseg; sgi++) {
        struct frame *f;
        const uint8_t *pl = d->payload;
        size_t plen = d->plen;
        uint8_t flags;
        uint32_t seq;

        if (t->nfr == TR_MAX_PKTS)
            TFAIL("at most %u packets per request (a split TLS hello counts as 2)", TR_MAX_PKTS);
        f = &t->fr[t->nfr];
        f->desc = (uint16_t)idx;
        f->segment = (uint8_t)sgi;
        f->in_port = d->in_port;
        if (d->raw) {
            memcpy(f->data, d->raw, d->rawlen);
            f->len = (uint32_t)d->rawlen;
            t->nfr++;
            continue;
        }
        if (d->split) {
            pl = sgi == 0 ? d->payload : d->payload + d->split;
            plen = sgi == 0 ? d->split : d->plen - d->split;
        }
        flags = d->has_flags ? d->tcp_flags : plen ? 0x18 : 0x10;
        seq = d->h.proto == 6 ? seq_next(t, &d->h, &d->seq, d->has_seq && sgi == 0, plen, flags) : 0;
        if (!d->vxlan) {
            struct bld b = {f->data, 0, TR_MAX_LEN, 0};
            build_frame(t, &b, &d->h, flags, seq, d->ack, pl, plen);
            if (b.err)
                TFAIL("packets[%u]: frame longer than %u bytes", idx, TR_MAX_LEN);
            f->len = (uint32_t)b.n;
        } else {
            /* 先构造内层帧，再在外面加 VXLAN/UDP/IP/以太网 */
            uint8_t *inner = malloc(TR_MAX_LEN + 8);
            struct bld b = {inner ? inner + 8 : NULL, 0, TR_MAX_LEN, inner == NULL}, ob = {f->data, 0, TR_MAX_LEN, 0};

            if (inner == NULL)
                TFAIL("out of memory");
            build_frame(t, &b, &d->h, flags, seq, d->ack, pl, plen);
            if (!b.err) {
                memset(inner, 0, 8);
                inner[0] = 0x08;                            /* VNI 有效 */
                df_wr32(inner + 4, d->vni << 8);
                build_frame(t, &ob, &d->outer, 0, 0, 0, inner, b.n + 8);
            }
            free(inner);
            if (b.err || ob.err)
                TFAIL("packets[%u]: frame longer than %u bytes", idx, TR_MAX_LEN);
            f->len = (uint32_t)ob.n;
        }
        t->nfr++;
    }
    return 0;
}

/* ---------------- 结果 ---------------- */

static const char *hdr_name(uint8_t type)
{
    static const char *const n[] = {
        [DF_HDR_ETH] = "eth", [DF_HDR_VLAN] = "vlan", [DF_HDR_MPLS] = "mpls", [DF_HDR_PW_CW] = "pw_cw",
        [DF_HDR_IPV4] = "ipv4", [DF_HDR_IPV6] = "ipv6", [DF_HDR_GRE] = "gre", [DF_HDR_VXLAN] = "vxlan",
        [DF_HDR_UDP] = "udp", [DF_HDR_TCP] = "tcp", [DF_HDR_SCTP] = "sctp", [DF_HDR_ICMP] = "icmp",
        [DF_HDR_ICMP6] = "icmp6", [DF_HDR_ESP] = "esp", [DF_HDR_AH] = "ah",
    };
    return type < DF_ARRAY_SIZE(n) && n[type] ? n[type] : "?";
}

static const char *src_name(uint8_t src)
{
    switch (src & ~DF_TS_CACHED) {
    case DF_TS_EXACT: return "exact";
    case DF_TS_ACL: return "acl";
    case DF_TS_ACL_WIDE: return "acl_wide";
    case DF_TS_DYN: return "dynamic";
    case DF_TS_KW: return "keyword";
    case DF_TS_INFO: return "info";
    case DF_TS_COMBO: return "combo";
    default: return "?";
    }
}

static const char *res_name(uint8_t r)
{
    switch (r) {
    case DF_TR_DISABLED: return "disabled";
    case DF_TR_NOMATCH: return "no_match";
    case DF_TR_FWD: return "forward";
    case DF_TR_DROP_RULE: return "drop_rule";
    case DF_TR_DROP_NOPAYLOAD: return "drop_tcp_no_payload";
    case DF_TR_DROP_FIRSTN: return "drop_first_n";
    case DF_TR_DROP_SAMPLE: return "drop_sample";
    case DF_TR_DROP_NOGROUP: return "drop_no_output_port";
    case DF_TR_DROP_NOMBUF: return "drop_no_mbuf";
    case DF_TR_DROP_ACTION: return "drop_rewrite_failed";
    default: return "none";
    }
}

static void w_hex(struct df_jw *w, const char *k, const uint8_t *p, size_t n)
{
    static const char hx[] = "0123456789abcdef";
    char b[2 * DF_TRACE_HEAD + 1];

    n = DF_MIN(n, (size_t)DF_TRACE_HEAD);
    for (size_t i = 0; i < n; i++) {
        b[2 * i] = hx[p[i] >> 4];
        b[2 * i + 1] = hx[p[i] & 15];
    }
    b[2 * n] = '\0';
    df_jw_kstr(w, k, b);
}

static const char *port_name(const struct df_app *a, unsigned i)
{
    return i < a->sh.nports && i < DF_MAX_PORTS && memchr(a->sh.port_name[i], '\0', 32) ? a->sh.port_name[i] : "";
}

static void w_key(struct df_jw *w, const struct df_key5 *k)
{
    char s[INET6_ADDRSTRLEN], d[INET6_ADDRSTRLEN];
    int af = k->family == DF_AF_V6 ? AF_INET6 : AF_INET;

    inet_ntop(af, k->sip, s, sizeof(s));
    inet_ntop(af, k->dip, d, sizeof(d));
    df_jw_kuint(w, "family", k->family);
    df_jw_kuint(w, "proto", k->proto);
    df_jw_kstr(w, "sip", s);
    df_jw_kuint(w, "sport", k->sport);
    df_jw_kstr(w, "dip", d);
    df_jw_kuint(w, "dport", k->dport);
}

static void w_parse(struct df_jw *w, const struct df_app *a, const struct df_trace_rec *r)
{
    const struct df_pkt_meta *pm = &r->pm;
    int inner = a->sh.match_inner;
    uint16_t poff, plen;

    df_jw_key(w, "parse");
    df_jw_obj(w);
    df_jw_key(w, "layers");
    df_jw_arr(w);
    for (unsigned i = 0; i < pm->nhdr && i < DF_MAX_HDR; i++) {
        df_jw_obj(w);
        df_jw_kstr(w, "type", hdr_name(pm->hdr[i].type));
        df_jw_kuint(w, "off", pm->hdr[i].off);
        df_jw_kuint(w, "len", pm->hdr[i].len);
        df_jw_obj_end(w);
    }
    df_jw_arr_end(w);
    df_jw_kstr(w, "anomaly", df_anomaly_str(pm->anomaly));
    df_jw_kuint(w, "tunnel_depth", pm->tunnel_depth);
    df_jw_key(w, "vlans");
    df_jw_arr(w);
    for (unsigned i = 0; i < pm->nvlan && i < DF_MAX_VLAN; i++)
        df_jw_uint(w, pm->vlan_id[i]);
    df_jw_arr_end(w);
    df_jw_kstr(w, "fragment", !(pm->frag & DF_FRAG_IS_FRAG) ? "no" : (pm->frag & DF_FRAG_FIRST) ? "first" : "later");
    df_jw_kstr(w, "match_layer", inner ? "inner" : "outer");
    df_jw_key(w, "match");
    if (r->key.family == DF_AF_NONE) {
        df_jw_null(w);
    } else {
        df_jw_obj(w);
        w_key(w, &r->key);
        df_jw_obj_end(w);
    }
    df_match_payload(pm, inner, &poff, &plen);
    df_jw_kuint(w, "payload_off", poff);
    df_jw_kuint(w, "payload_len", plen);
    if (r->key.proto == 6)
        df_jw_kuint(w, "tcp_flags", df_match_tcpf(pm, inner));
    df_jw_obj_end(w);
}

static void w_rule_brief(struct df_jw *w, const struct df_app *a, uint32_t ridx)
{
    const struct df_rule_meta *mt = df_meta(&a->sh, ridx);

    df_jw_kuint(w, "id", mt->rule_id);
    df_jw_kstr(w, "type", df_rule_type_name(mt->type));
    df_jw_kuint(w, "prio", mt->prio);
}

static void w_user(struct df_jw *w, struct df_app *a, unsigned u, const struct df_trace_user *tu)
{
    const struct df_user_sh *us = &a->sh.u[u];
    struct df_names nm = df_app_names(a);
    const char *name = u < a->cfg.nusers && memchr(a->cfg.users[u].name, '\0', 32) ? a->cfg.users[u].name : "";

    df_jw_obj(w);
    df_jw_kuint(w, "index", u);
    df_jw_kstr(w, "name", name);
    df_jw_kbool(w, "enabled", us->enabled);
    df_jw_key(w, "candidates");
    df_jw_arr(w);
    for (unsigned i = 0; i < tu->ncand && i < DF_TRACE_CAND; i++) {
        uint32_t r = tu->cand[i];
        if (!df_ridx_valid(r) || df_ridx_user(r) != u || df_ridx_local(r) > us->max_rules)
            continue;
        df_jw_obj(w);
        w_rule_brief(w, a, r);
        df_jw_kstr(w, "source", src_name(tu->src[i]));
        df_jw_kbool(w, "cached", (tu->src[i] & DF_TS_CACHED) != 0);
        df_jw_obj_end(w);
    }
    df_jw_arr_end(w);
    if (tu->cand_lost)
        df_jw_kuint(w, "candidates_not_shown", tu->cand_lost);
    df_jw_key(w, "winner");
    if (df_ridx_valid(tu->best) && df_ridx_user(tu->best) == u && df_ridx_local(tu->best) <= us->max_rules) {
        df_jw_obj(w);
        w_rule_brief(w, a, tu->best);
        df_jw_obj_end(w);
    } else {
        df_jw_null(w);
    }
    df_jw_kstr(w, "result", res_name(tu->result));
    if (tu->result != DF_TR_NONE && tu->result != DF_TR_DISABLED && tu->result != DF_TR_NOMATCH &&
        us->act && tu->action < DF_MAX_ACTIONS) {
        const struct df_action *act = &us->act[tu->action];
        df_jw_kbool(w, "default_action", tu->by_default);
        df_jw_key(w, "action");
        df_action_to_json(w, act, u, &nm);
        df_jw_kstr(w, "verdict", act->verdict == DF_V_FWD ? "forward" : "drop");
    }
    if (tu->result == DF_TR_FWD) {
        df_jw_key(w, "output");
        df_jw_obj(w);
        df_jw_kstr(w, "port", port_name(a, tu->out_port));
        df_jw_kuint(w, "port_index", tu->out_port);
        df_jw_kuint(w, "len", tu->out_len);
        w_hex(w, "head", tu->out_head, DF_MIN((size_t)tu->out_len, (size_t)DF_TRACE_HEAD));
        df_jw_obj_end(w);
    }
    if (df_ridx_valid(tu->dyn_bind) && df_ridx_user(tu->dyn_bind) == u && df_ridx_local(tu->dyn_bind) <= us->max_rules) {
        df_jw_key(w, "dynamic_bound");
        df_jw_obj(w);
        w_rule_brief(w, a, tu->dyn_bind);
        df_jw_obj_end(w);
    }
    df_jw_obj_end(w);
}

/* 处理完之后流表里的状态（探测 worker 在本线程运行，直接读它的流表是安全的） */
static void w_flow_after(struct df_jw *w, struct df_app *a, const struct df_trace_rec *r, int user)
{
    static const char *const st[] = {"none", "new", "existing", "table_full"};
    struct df_flow_tbl *ft = df_worker_flows(a->probe);
    struct df_fkey fk;
    const struct df_fkey *kp = &fk;
    int32_t i = -1;

    df_jw_key(w, "flow");
    df_jw_obj(w);
    df_jw_kstr(w, "state", st[r->flow < 4 ? r->flow : 0]);
    if (r->flow == 1 || r->flow == 2) {
        df_jw_kstr(w, "dir", r->dir ? "reply" : "orig");
        df_fkey_make(&fk, &r->key);
        df_flow_lookup_bulk(ft, &kp, 1, &i);
        if (i >= 0) {
            df_jw_key(w, "after");
            df_api_flow_json(w, a, -1, df_flow_at(ft, i), df_worker_now(a->probe), df_worker_unix_ms(a->probe, 0),
                             user);
        }
    }
    df_jw_obj_end(w);
}

static uint64_t real_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

int df_trace_run(struct df_app *a, int user, const struct df_jval *body, struct df_jw *out, struct df_err *e)
{
    struct tctx t;
    const struct df_jval *list = NULL;
    struct df_trace_rec *rec = NULL;
    struct pkt_desc d;
    unsigned n;
    int st = 0;

    memset(&t, 0, sizeof(t));
    t.a = a;
    t.e = e;
    if (a->probe == NULL || a->probe_pool == NULL) {
        DF_ERRF(e, "trace is not available (no probe worker)");
        return 503;
    }
    if (body == NULL || body->type != DF_JOBJ) {
        DF_ERRF(e, "body must be a packet object or {\"packets\":[...]}");
        return 400;
    }
    if ((list = df_json_get(body, "packets")) != NULL) {
        if (body->n != 1) {
            DF_ERRF(e, "only \"packets\" is allowed next to the packet list");
            return 400;
        }
        if (list->type != DF_JARR || list->n == 0 || list->n > TR_MAX_PKTS) {
            DF_ERRF(e, "\"packets\" must be an array of 1..%u packets", TR_MAX_PKTS);
            return 400;
        }
    }
    n = list ? list->n : 1;
    t.fr = malloc(sizeof(*t.fr) * TR_MAX_PKTS);
    rec = malloc(sizeof(*rec));
    if (t.fr == NULL || rec == NULL) {
        DF_ERRF(e, "out of memory");
        st = 500;
        goto out;
    }
    /* 先全部构造，有错就不处理任何报文 */
    for (unsigned i = 0; i < n; i++) {
        int rc = parse_desc(&t, list ? &list->u.kids[i] : body, i, &d);
        if (rc == 0)
            rc = make_frames(&t, &d, i);
        desc_free(&d);
        if (rc < 0) {
            st = 400;
            goto out;
        }
    }
    df_worker_probe_reset(a->probe);
    df_worker_set_time(a->probe, (uint32_t)((real_ms() - df_worker_unix_ms(a->probe, 0)) / 1000));
    df_jw_obj(out);
    if (user >= 0)
        df_jw_kuint(out, "user", (unsigned)user);
    df_jw_key(out, "packets");
    df_jw_arr(out);
    for (unsigned i = 0; i < t.nfr; i++) {
        struct frame *f = &t.fr[i];
        struct rte_mbuf *m = rte_pktmbuf_alloc(a->probe_pool);
        struct df_mbuf_priv *pv;
        char *dst;

        if (m == NULL || (dst = rte_pktmbuf_append(m, (uint16_t)f->len)) == NULL) {
            rte_pktmbuf_free(m);
            DF_ERRF(e, "trace: no mbuf for packet %u", i);
            st = 500;
            goto out;
        }
        memcpy(dst, f->data, f->len);
        pv = rte_mbuf_to_priv(m);
        pv->magic = 0;
        memset(rec, 0, sizeof(*rec));
        df_worker_set_trace(a->probe, rec);
        df_worker_process(a->probe, &m, 1, f->in_port);    /* 输出由 probe_tx 释放 */
        df_worker_set_trace(a->probe, NULL);

        df_jw_obj(out);
        df_jw_kuint(out, "index", i);
        df_jw_kuint(out, "packet", f->desc);
        if (f->segment || (i + 1 < t.nfr && t.fr[i + 1].desc == f->desc))
            df_jw_kuint(out, "segment", f->segment);
        df_jw_kuint(out, "len", f->len);
        df_jw_kstr(out, "in_port", port_name(a, f->in_port));
        if (rec->parsed) {
            w_parse(out, a, rec);
            w_flow_after(out, a, rec, user);
        }
        df_jw_key(out, "users");
        df_jw_arr(out);
        for (unsigned u = 0; u < a->sh.nusers && u < DF_MAX_USER; u++)
            if (user < 0 || (unsigned)user == u)
                w_user(out, a, u, &rec->u[u]);
        df_jw_arr_end(out);
        df_jw_obj_end(out);
    }
    df_jw_arr_end(out);
    df_jw_obj_end(out);
out:
    free(t.fr);
    free(rec);
    return st;
}
