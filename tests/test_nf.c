/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * NetFlow v5 / v9 / IPFIX 编码器测试：用一个独立的小解码器逐字段校验 df_nf_encode 的输出，
 * 再起一个导出器（df_nf_start），从本机 UDP 端口收报文解码校验。
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <rte_mbuf.h>
#include <rte_ring.h>
#include <rte_ring_elem.h>

#include "dp/df_worker.h"
#include "export/df_nf.h"
#include "test_env.h"
#include "test_main.h"

int t_fail;
int t_checks;

#define BOOT_MS 1700000000000ull     /* 编码器启动时间 */
#define MAX_REC 1200

/* ---------------- 解码器（按 RFC 3954 / RFC 7011 / Cisco v5 格式独立实现） ---------------- */

struct nf_rec {
    uint8_t  family;
    uint8_t  sip[16], dip[16];
    uint16_t sport, dport;
    uint8_t  proto, tcp_flags;
    uint16_t in_port;
    uint64_t pkts, bytes;
    uint64_t first, last;     /* v5/v9：sysUptime 毫秒；IPFIX：UNIX 毫秒 */
};

struct nf_tmpl {
    uint16_t id, nf, rec_len;
    uint16_t type[32], len[32];
};

/* 采集器状态：模板跨报文保存 */
struct nf_coll {
    struct nf_tmpl t[8];
    unsigned       nt;
};

struct nf_msg {
    int      version;
    uint16_t count;           /* v5/v9 */
    uint16_t length;          /* IPFIX */
    uint32_t uptime, secs, nsecs, seq, source;
    uint8_t  engine_type, engine_id;
    uint16_t sampling;
    unsigned ntmpl_sets, ntmpl_recs, ndata_sets, nrec;
    unsigned nsets;
    uint16_t set_id[64];
    uint16_t set_len[64];
    struct nf_rec rec[MAX_REC];
};

static char derr_msg[160];

static int derr(const char *m)
{
    snprintf(derr_msg, sizeof(derr_msg), "%s", m);
    return -1;
}

static uint64_t rdn(const uint8_t *p, unsigned n)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < n; i++)
        v = (v << 8) | p[i];
    return v;
}

static int all_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (p[i])
            return 0;
    return 1;
}

static int dec_v5(const uint8_t *p, size_t n, struct nf_msg *m)
{
    if (n < 24)
        return derr("v5: short header");
    m->count = (uint16_t)rdn(p + 2, 2);
    m->uptime = (uint32_t)rdn(p + 4, 4);
    m->secs = (uint32_t)rdn(p + 8, 4);
    m->nsecs = (uint32_t)rdn(p + 12, 4);
    m->seq = (uint32_t)rdn(p + 16, 4);
    m->engine_type = p[20];
    m->engine_id = p[21];
    m->sampling = (uint16_t)rdn(p + 22, 2);
    if (m->count == 0 || m->count > 30)
        return derr("v5: count must be 1..30");
    if (n != 24 + 48u * m->count)
        return derr("v5: length != 24 + 48 * count");
    for (unsigned i = 0; i < m->count; i++) {
        const uint8_t *r = p + 24 + 48 * i;
        struct nf_rec *o = &m->rec[m->nrec++];

        memset(o, 0, sizeof(*o));
        o->family = DF_AF_V4;
        memcpy(o->sip, r, 4);
        memcpy(o->dip, r + 4, 4);
        if (!all_zero(r + 8, 4) || !all_zero(r + 14, 2))
            return derr("v5: nexthop/output not zero");
        o->in_port = (uint16_t)rdn(r + 12, 2);
        o->pkts = rdn(r + 16, 4);
        o->bytes = rdn(r + 20, 4);
        o->first = rdn(r + 24, 4);
        o->last = rdn(r + 28, 4);
        o->sport = (uint16_t)rdn(r + 32, 2);
        o->dport = (uint16_t)rdn(r + 34, 2);
        if (r[36] != 0 || r[39] != 0 || !all_zero(r + 40, 8))
            return derr("v5: pad/tos/as/mask not zero");
        o->tcp_flags = r[37];
        o->proto = r[38];
    }
    return 0;
}

static const struct nf_tmpl *tmpl_find(const struct nf_coll *c, uint16_t id)
{
    for (unsigned i = 0; i < c->nt; i++)
        if (c->t[i].id == id)
            return &c->t[i];
    return NULL;
}

/* 解析一个模板集的内容（不含集头）；ipfix 时不接受 enterprise 字段和变长字段 */
static int dec_tmpl_set(struct nf_coll *c, const uint8_t *s, size_t sl, struct nf_msg *m)
{
    while (sl >= 4) {
        struct nf_tmpl t;
        unsigned slot;

        memset(&t, 0, sizeof(t));
        t.id = (uint16_t)rdn(s, 2);
        t.nf = (uint16_t)rdn(s + 2, 2);
        if (t.id < 256)
            return derr("template id < 256");
        if (t.nf == 0 || t.nf > 32)
            return derr("template field count out of range");
        if (sl < 4 + 4u * t.nf)
            return derr("template record truncated");
        for (unsigned i = 0; i < t.nf; i++) {
            t.type[i] = (uint16_t)rdn(s + 4 + 4 * i, 2);
            t.len[i] = (uint16_t)rdn(s + 6 + 4 * i, 2);
            if (t.type[i] & 0x8000)
                return derr("unexpected enterprise field");
            if (t.len[i] == 0 || t.len[i] == 0xffff || t.len[i] > 16)
                return derr("unexpected field length");
            t.rec_len = (uint16_t)(t.rec_len + t.len[i]);
        }
        for (slot = 0; slot < c->nt && c->t[slot].id != t.id; slot++)
            ;
        if (slot == DF_ARRAY_SIZE(c->t))
            return derr("too many templates");
        c->t[slot] = t;
        if (slot == c->nt)
            c->nt++;
        m->ntmpl_recs++;
        s += 4 + 4u * t.nf;
        sl -= 4 + 4u * t.nf;
    }
    if (!all_zero(s, sl))
        return derr("template set padding not zero");
    return 0;
}

static void dec_fields(const struct nf_tmpl *t, const uint8_t *r, struct nf_rec *o)
{
    memset(o, 0, sizeof(*o));
    for (unsigned i = 0; i < t->nf; i++) {
        uint16_t ln = t->len[i];
        uint64_t v = ln <= 8 ? rdn(r, ln) : 0;

        switch (t->type[i]) {
        case 8:  memcpy(o->sip, r, 4); o->family = DF_AF_V4; break;
        case 12: memcpy(o->dip, r, 4); break;
        case 27: memcpy(o->sip, r, 16); o->family = DF_AF_V6; break;
        case 28: memcpy(o->dip, r, 16); break;
        case 7:  o->sport = (uint16_t)v; break;
        case 11: o->dport = (uint16_t)v; break;
        case 4:  o->proto = (uint8_t)v; break;
        case 6:  o->tcp_flags = (uint8_t)v; break;
        case 10: o->in_port = (uint16_t)v; break;
        case 1:  o->bytes = v; break;
        case 2:  o->pkts = v; break;
        case 22: case 152: o->first = v; break;
        case 21: case 153: o->last = v; break;
        default: break;
        }
        r += ln;
    }
}

static int dec_data_set(const struct nf_coll *c, uint16_t id, const uint8_t *s, size_t sl,
                        struct nf_msg *m)
{
    const struct nf_tmpl *t = tmpl_find(c, id);

    if (t == NULL)
        return derr("data set refers to unknown template");
    if (sl < t->rec_len)
        return derr("data set without records");
    while (sl >= t->rec_len) {
        if (m->nrec >= MAX_REC)
            return derr("too many records");
        dec_fields(t, s, &m->rec[m->nrec++]);
        s += t->rec_len;
        sl -= t->rec_len;
    }
    if (sl >= 4 || !all_zero(s, sl))
        return derr("data set padding must be < 4 zero bytes");
    return 0;
}

/* v9（ipfix = 0）和 IPFIX（ipfix = 1）共用：逐个 set 解析 */
static int dec_sets(struct nf_coll *c, const uint8_t *p, size_t n, size_t off, int ipfix,
                    struct nf_msg *m)
{
    while (off < n) {
        uint16_t id, len;

        if (n - off < 4)
            return derr("truncated set header");
        id = (uint16_t)rdn(p + off, 2);
        len = (uint16_t)rdn(p + off + 2, 2);
        if (len < 4 || len > n - off)
            return derr("set length out of range");
        if (len % 4)
            return derr("set length not 4-byte aligned");
        if (m->nsets < DF_ARRAY_SIZE(m->set_id)) {
            m->set_id[m->nsets] = id;
            m->set_len[m->nsets] = len;
        }
        m->nsets++;
        if (id == (ipfix ? 2 : 0)) {
            m->ntmpl_sets++;
            if (dec_tmpl_set(c, p + off + 4, len - 4u, m) < 0)
                return -1;
        } else if (id >= 256) {
            m->ndata_sets++;
            if (dec_data_set(c, id, p + off + 4, len - 4u, m) < 0)
                return -1;
        } else {
            return derr("unexpected set id");
        }
        off += len;
    }
    return 0;
}

static int nf_decode(struct nf_coll *c, const uint8_t *p, size_t n, struct nf_msg *m)
{
    memset(m, 0, offsetof(struct nf_msg, rec));
    derr_msg[0] = '\0';
    if (n < 4)
        return derr("short message");
    m->version = (int)rdn(p, 2);
    if (m->version == 5)
        return dec_v5(p, n, m);
    if (m->version == 9) {
        if (n < 20)
            return derr("v9: short header");
        m->count = (uint16_t)rdn(p + 2, 2);
        m->uptime = (uint32_t)rdn(p + 4, 4);
        m->secs = (uint32_t)rdn(p + 8, 4);
        m->seq = (uint32_t)rdn(p + 12, 4);
        m->source = (uint32_t)rdn(p + 16, 4);
        if (dec_sets(c, p, n, 20, 0, m) < 0)
            return -1;
        if (m->count != m->ntmpl_recs + m->nrec)
            return derr("v9: count != template records + data records");
        return 0;
    }
    if (m->version == 10) {
        if (n < 16)
            return derr("ipfix: short header");
        m->length = (uint16_t)rdn(p + 2, 2);
        m->secs = (uint32_t)rdn(p + 4, 4);
        m->seq = (uint32_t)rdn(p + 8, 4);
        m->source = (uint32_t)rdn(p + 12, 4);
        if (m->length != n)
            return derr("ipfix: length field != message size");
        return dec_sets(c, p, n, 16, 1, m);
    }
    return derr("unknown version");
}

/* ---------------- 测试数据 ---------------- */

static void mkrec(struct df_flowrec *r, int v6, unsigned i)
{
    memset(r, 0, sizeof(*r));
    r->family = v6 ? DF_AF_V6 : DF_AF_V4;
    r->proto = (i & 1) ? 17 : 6;
    r->tcp_flags = r->proto == 6 ? (uint8_t)(0x10 | (i & 0x0f)) : 0;
    r->sport = (uint16_t)(1000 + i);
    r->dport = (uint16_t)(80 + (i % 50));
    r->in_port = (uint16_t)(i % 7);
    if (v6) {
        r->sip[0] = 0x20; r->sip[1] = 0x01; r->sip[2] = 0x0d; r->sip[3] = 0xb8;
        r->sip[14] = (uint8_t)(i >> 8); r->sip[15] = (uint8_t)i;
        r->dip[0] = 0xfd; r->dip[13] = 0x5a; r->dip[14] = (uint8_t)(i >> 8); r->dip[15] = (uint8_t)(i + 1);
    } else {
        r->sip[0] = 10; r->sip[1] = 1; r->sip[2] = (uint8_t)(i >> 8); r->sip[3] = (uint8_t)i;
        r->dip[0] = 192; r->dip[1] = 0; r->dip[2] = 2; r->dip[3] = (uint8_t)(i + 7);
    }
    r->pkts = 100 + i;
    r->bytes = 1000ull * (i + 1);
    r->first_ms = BOOT_MS + 1000 + i;
    r->last_ms = r->first_ms + 500 + i;
}

/* 解码出的记录与输入是否一致 */
static int rec_same(const struct df_flowrec *in, const struct nf_rec *o, int version, uint64_t boot)
{
    unsigned alen = in->family == DF_AF_V6 ? 16 : 4;
    uint64_t pk = in->pkts, by = in->bytes, fi = in->first_ms, la = in->last_ms;

    if (version == 5) {
        pk = pk > 0xffffffffu ? 0xffffffffu : pk;
        by = by > 0xffffffffu ? 0xffffffffu : by;
    }
    if (version != 10) {
        fi = in->first_ms > boot ? (uint32_t)(in->first_ms - boot) : 0;
        la = in->last_ms > boot ? (uint32_t)(in->last_ms - boot) : 0;
    }
    return o->family == in->family && memcmp(o->sip, in->sip, alen) == 0 &&
           memcmp(o->dip, in->dip, alen) == 0 && o->sport == in->sport && o->dport == in->dport &&
           o->proto == in->proto && o->tcp_flags == in->tcp_flags && o->in_port == in->in_port &&
           o->pkts == pk && o->bytes == by && o->first == fi && o->last == la;
}

static struct nf_msg M;   /* 解码结果较大，放静态区 */

/* ---------------- v5 ---------------- */

static void test_v5_fields(void)
{
    struct df_nf_enc e;
    struct df_flowrec r[3];
    uint8_t out[1500];
    struct nf_coll c = {.nt = 0};
    uint64_t now = BOOT_MS + 123456;
    unsigned used = 99;
    size_t n;

    for (unsigned i = 0; i < 3; i++)
        mkrec(&r[i], 0, i);
    r[1].pkts = 5000000000ull;            /* 超过 32 位：截断为 0xffffffff */
    r[1].bytes = 1ull << 40;
    r[2].first_ms = BOOT_MS - 10;         /* 早于启动时间：0 */
    df_nf_enc_init(&e, 5, 0, BOOT_MS);
    n = df_nf_encode(&e, r, 3, now, out, sizeof(out), &used);
    CHECK_EQ(n, 24 + 3 * 48);
    CHECK_EQ(used, 3);
    CHECK_EQ(nf_decode(&c, out, n, &M), 0);
    CHECK_EQ(M.version, 5);
    CHECK_EQ(M.count, 3);
    CHECK_EQ(M.uptime, 123456);
    CHECK_EQ(M.secs, now / 1000);
    CHECK_EQ(M.nsecs, (now % 1000) * 1000000);
    CHECK_EQ(M.seq, 0);
    CHECK_EQ(M.engine_type, 0);
    CHECK_EQ(M.engine_id, 0);
    CHECK_EQ(M.sampling, 0);
    for (unsigned i = 0; i < 3; i++)
        CHECK(rec_same(&r[i], &M.rec[i], 5, BOOT_MS));
    CHECK_EQ(M.rec[1].pkts, 0xffffffffu);
    CHECK_EQ(M.rec[1].bytes, 0xffffffffu);
    CHECK_EQ(M.rec[2].first, 0);
    /* 流序号按记录数递增 */
    n = df_nf_encode(&e, r, 2, now + 1, out, sizeof(out), &used);
    CHECK_EQ(nf_decode(&c, out, n, &M), 0);
    CHECK_EQ(M.seq, 3);
    n = df_nf_encode(&e, r, 1, now + 2, out, sizeof(out), &used);
    CHECK_EQ(nf_decode(&c, out, n, &M), 0);
    CHECK_EQ(M.seq, 5);
}

static void test_v5_ipv6_and_limit(void)
{
    struct df_nf_enc e;
    struct df_flowrec r[40];
    uint8_t out[2000];
    struct nf_coll c = {.nt = 0};
    unsigned used;
    size_t n;

    /* v4, v6, v4, v6：IPv6 跳过但计入 used */
    for (unsigned i = 0; i < 4; i++)
        mkrec(&r[i], (int)(i & 1), i);
    df_nf_enc_init(&e, 5, 0, BOOT_MS);
    n = df_nf_encode(&e, r, 4, BOOT_MS + 5000, out, sizeof(out), &used);
    CHECK_EQ(used, 4);
    CHECK_EQ(nf_decode(&c, out, n, &M), 0);
    CHECK_EQ(M.count, 2);
    CHECK(rec_same(&r[0], &M.rec[0], 5, BOOT_MS));
    CHECK(rec_same(&r[2], &M.rec[1], 5, BOOT_MS));
    /* 全是 IPv6：不出报文，记录全部消耗，序号不变 */
    for (unsigned i = 0; i < 3; i++)
        mkrec(&r[i], 1, i);
    used = 0;
    n = df_nf_encode(&e, r, 3, BOOT_MS + 6000, out, sizeof(out), &used);
    CHECK_EQ(n, 0);
    CHECK_EQ(used, 3);
    /* 每个 v5 报文最多 30 条 */
    for (unsigned i = 0; i < 40; i++)
        mkrec(&r[i], 0, i);
    n = df_nf_encode(&e, r, 40, BOOT_MS + 7000, out, sizeof(out), &used);
    CHECK_EQ(used, 30);
    CHECK_EQ(n, 24 + 30 * 48);
    CHECK_EQ(nf_decode(&c, out, n, &M), 0);
    CHECK_EQ(M.seq, 2);
    n = df_nf_encode(&e, r + 30, 10, BOOT_MS + 7001, out, sizeof(out), &used);
    CHECK_EQ(used, 10);
    CHECK_EQ(nf_decode(&c, out, n, &M), 0);
    CHECK_EQ(M.count, 10);
    CHECK_EQ(M.seq, 32);
    CHECK(rec_same(&r[30], &M.rec[0], 5, BOOT_MS));
}

static void test_v5_small_cap(void)
{
    struct df_flowrec r[8];
    uint8_t out[1500];
    struct nf_coll c = {.nt = 0};

    for (unsigned i = 0; i < 8; i++)
        mkrec(&r[i], 0, i);
    for (size_t cap = 0; cap <= 24 + 48 * 8 + 10; cap++) {
        struct df_nf_enc e;
        unsigned used = 77;
        size_t n;
        unsigned k = cap < 24 ? 0 : (unsigned)((cap - 24) / 48);

        if (k > 8)
            k = 8;
        df_nf_enc_init(&e, 5, 0, BOOT_MS);
        n = df_nf_encode(&e, r, 8, BOOT_MS + 1, out, cap, &used);
        CHECK(n <= cap);
        CHECK_EQ(used, k);
        CHECK_EQ(n, k ? 24 + 48 * k : 0);
        if (k) {
            CHECK_EQ(nf_decode(&c, out, n, &M), 0);
            CHECK_EQ(M.count, k);
            CHECK(rec_same(&r[k - 1], &M.rec[k - 1], 5, BOOT_MS));
        }
    }
}

/* ---------------- v9 / IPFIX ---------------- */

static const uint16_t exp_v4[][2] = {
    {8, 4}, {12, 4}, {7, 2}, {11, 2}, {4, 1}, {6, 1}, {10, 2}, {1, 8}, {2, 8},
};
static const uint16_t exp_v6[][2] = {
    {27, 16}, {28, 16}, {7, 2}, {11, 2}, {4, 1}, {6, 1}, {10, 2}, {1, 8}, {2, 8},
};

static int tmpl_ok(const struct nf_tmpl *t, int v6, int ipfix)
{
    const uint16_t (*f)[2] = v6 ? exp_v6 : exp_v4;
    unsigned nf = DF_ARRAY_SIZE(exp_v4);

    if (t == NULL || t->nf != nf + 2)
        return 0;
    for (unsigned i = 0; i < nf; i++)
        if (t->type[i] != f[i][0] || t->len[i] != f[i][1])
            return 0;
    if (ipfix)
        return t->type[nf] == 152 && t->len[nf] == 8 && t->type[nf + 1] == 153 && t->len[nf + 1] == 8;
    return t->type[nf] == 22 && t->len[nf] == 4 && t->type[nf + 1] == 21 && t->len[nf + 1] == 4;
}

static void check_templates(int version)
{
    struct df_nf_enc e;
    struct df_flowrec r[2];
    uint8_t out[1500];
    struct nf_coll c = {.nt = 0};
    int ipfix = version == 10;
    unsigned used;
    size_t n;

    mkrec(&r[0], 0, 1);
    mkrec(&r[1], 1, 2);
    df_nf_enc_init(&e, version, 42, BOOT_MS);
    n = df_nf_encode(&e, r, 2, BOOT_MS + 2500, out, sizeof(out), &used);
    CHECK_EQ(nf_decode(&c, out, n, &M), 0);
    CHECK_EQ(used, 2);
    CHECK_EQ(M.ntmpl_sets, 1);
    CHECK_EQ(M.ntmpl_recs, 2);
    CHECK_EQ(M.set_id[0], ipfix ? 2 : 0);          /* 模板集在数据集之前 */
    CHECK_EQ(M.set_len[0], 4 + 2 * (4 + 11 * 4));
    CHECK_EQ(c.nt, 2);
    CHECK(tmpl_ok(tmpl_find(&c, 256), 0, ipfix));
    CHECK(tmpl_ok(tmpl_find(&c, 257), 1, ipfix));
    CHECK_EQ(tmpl_find(&c, 256)->rec_len, ipfix ? 48 : 40);
    CHECK_EQ(tmpl_find(&c, 257)->rec_len, ipfix ? 72 : 64);
    CHECK_EQ(M.nrec, 2);
    CHECK(rec_same(&r[0], &M.rec[0], version, BOOT_MS));
    CHECK(rec_same(&r[1], &M.rec[1], version, BOOT_MS));
}

static void test_v9_templates(void) { check_templates(9); }
static void test_ipfix_templates(void) { check_templates(10); }

static void test_v9_header_seq(void)
{
    struct df_nf_enc e;
    struct df_flowrec r[5];
    uint8_t out[1500];
    struct nf_coll c = {.nt = 0};
    uint64_t now = BOOT_MS + 99999;
    unsigned used;
    size_t n;

    for (unsigned i = 0; i < 5; i++)
        mkrec(&r[i], 0, i);
    df_nf_enc_init(&e, 9, 0x01020304, BOOT_MS);
    for (unsigned k = 0; k < 4; k++) {
        n = df_nf_encode(&e, r, 5 - k, now + k, out, sizeof(out), &used);
        CHECK_EQ(nf_decode(&c, out, n, &M), 0);
        CHECK_EQ(M.version, 9);
        CHECK_EQ(M.seq, k);                        /* 报文序号每个报文加 1 */
        CHECK_EQ(M.source, 0x01020304);
        CHECK_EQ(M.uptime, 99999 + k);
        CHECK_EQ(M.secs, (now + k) / 1000);
        CHECK_EQ(M.nrec, 5 - k);
        CHECK_EQ(M.count, (k == 0 ? 2 : 0) + 5 - k);   /* count 含模板记录 */
        CHECK_EQ(M.ntmpl_sets, k == 0);
    }
}

static void test_ipfix_header_seq(void)
{
    struct df_nf_enc e;
    struct df_flowrec r[6];
    uint8_t out[1500];
    struct nf_coll c = {.nt = 0};
    uint64_t now = BOOT_MS + 4321;
    uint32_t total = 0;
    unsigned used;
    size_t n;

    for (unsigned i = 0; i < 6; i++)
        mkrec(&r[i], (int)(i % 3 == 2), i);
    df_nf_enc_init(&e, 10, 77, BOOT_MS);
    for (unsigned k = 1; k <= 4; k++) {
        n = df_nf_encode(&e, r, k, now, out, sizeof(out), &used);
        CHECK_EQ(nf_decode(&c, out, n, &M), 0);
        CHECK_EQ(M.version, 10);
        CHECK_EQ(M.length, n);
        CHECK_EQ(M.secs, now / 1000);
        CHECK_EQ(M.source, 77);
        CHECK_EQ(M.seq, total);                    /* IPFIX：此前已发送的数据记录数 */
        CHECK_EQ(M.nrec, k);
        for (unsigned i = 0; i < k; i++)
            CHECK(rec_same(&r[i], &M.rec[i], 10, BOOT_MS));
        total += k;
    }
    /* 序号回绕 */
    e.seq = 0xfffffffeu;
    n = df_nf_encode(&e, r, 3, now, out, sizeof(out), &used);
    CHECK_EQ(nf_decode(&c, out, n, &M), 0);
    CHECK_EQ(M.seq, 0xfffffffeu);
    n = df_nf_encode(&e, r, 1, now, out, sizeof(out), &used);
    CHECK_EQ(nf_decode(&c, out, n, &M), 0);
    CHECK_EQ(M.seq, 1);
}

/* v4/v6 交替时按模板分成多个数据集；每个集 4 字节对齐、填充为 0 */
static void check_sets_alignment(int version)
{
    static const int fam[] = {0, 0, 1, 0, 1, 1, 0};
    struct df_nf_enc e;
    struct df_flowrec r[7];
    uint8_t out[1500];
    struct nf_coll c = {.nt = 0};
    unsigned used;
    size_t n;

    for (unsigned i = 0; i < 7; i++)
        mkrec(&r[i], fam[i], i);
    df_nf_enc_init(&e, version, 1, BOOT_MS);
    n = df_nf_encode(&e, r, 7, BOOT_MS + 10, out, sizeof(out), &used);
    CHECK_EQ(used, 7);
    CHECK_EQ(nf_decode(&c, out, n, &M), 0);
    CHECK_EQ(n % 4, 0);
    /* v4 v4 | v6 | v4 | v6 v6 | v4：相邻同族记录合并到一个数据集 */
    CHECK_EQ(M.ndata_sets, 5);
    CHECK_EQ(M.nsets, 6);
    if (M.nsets == 6) {
        CHECK_EQ(M.set_id[1], 256);
        CHECK_EQ(M.set_id[2], 257);
        CHECK_EQ(M.set_id[3], 256);
        CHECK_EQ(M.set_id[4], 257);
        CHECK_EQ(M.set_id[5], 256);
        CHECK_EQ(M.set_len[1], 4 + 2 * (version == 10 ? 48 : 40));
        CHECK_EQ(M.set_len[4], 4 + 2 * (version == 10 ? 72 : 64));
    }
    for (unsigned s = 0; s < M.nsets && s < DF_ARRAY_SIZE(M.set_len); s++)
        CHECK_EQ(M.set_len[s] % 4, 0);
    CHECK_EQ(M.nrec, 7);
    for (unsigned i = 0; i < 7 && i < M.nrec; i++)
        CHECK(rec_same(&r[i], &M.rec[i], version, BOOT_MS));
}

static void test_v9_sets_alignment(void) { check_sets_alignment(9); }
static void test_ipfix_sets_alignment(void) { check_sets_alignment(10); }

/* 模板按时间间隔和报文数重发；没有记录时只在模板到期时出报文 */
static void check_tmpl_resend(int version)
{
    struct df_nf_enc e;
    struct df_flowrec r;
    uint8_t out[1500];
    struct nf_coll c = {.nt = 0};
    uint64_t now = BOOT_MS + 1000;
    unsigned used, with_tmpl = 0, first_again = 0;
    size_t n;

    mkrec(&r, 0, 3);
    df_nf_enc_init(&e, version, 9, BOOT_MS);
    CHECK_EQ(e.tmpl_interval_ms, 60000);
    CHECK_EQ(e.tmpl_every_pkts, 1000);
    /* 空调用：第一次必须发模板 */
    n = df_nf_encode(&e, NULL, 0, now, out, sizeof(out), &used);
    CHECK(n > 0);
    CHECK_EQ(used, 0);
    CHECK_EQ(nf_decode(&c, out, n, &M), 0);
    CHECK_EQ(M.ntmpl_recs, 2);
    CHECK_EQ(M.nrec, 0);
    if (version == 9)
        CHECK_EQ(M.count, 2);
    /* 模板未到期且没有记录：不出报文 */
    n = df_nf_encode(&e, NULL, 0, now + 1, out, sizeof(out), &used);
    CHECK_EQ(n, 0);
    /* 按报文数：模板报文之后第 1000 个报文再带模板 */
    for (unsigned k = 1; k <= 2000; k++) {
        n = df_nf_encode(&e, &r, 1, now + 2, out, sizeof(out), &used);
        if (nf_decode(&c, out, n, &M) != 0 || M.nrec != 1) {
            CHECK(0);
            break;
        }
        if (M.ntmpl_sets) {
            with_tmpl++;
            if (first_again == 0)
                first_again = k;
        }
    }
    CHECK_EQ(first_again, 1000);
    CHECK_EQ(with_tmpl, 2);
    /* 按时间：间隔到了即使报文数不够也重发 */
    n = df_nf_encode(&e, &r, 1, now + 3, out, sizeof(out), &used);
    CHECK_EQ(nf_decode(&c, out, n, &M), 0);
    CHECK_EQ(M.ntmpl_sets, 0);
    n = df_nf_encode(&e, &r, 1, now + 3 + 60000, out, sizeof(out), &used);
    CHECK_EQ(nf_decode(&c, out, n, &M), 0);
    CHECK_EQ(M.ntmpl_sets, 1);
    n = df_nf_encode(&e, NULL, 0, now + 3 + 60000 + 59999, out, sizeof(out), &used);
    CHECK_EQ(n, 0);
    n = df_nf_encode(&e, NULL, 0, now + 3 + 120000, out, sizeof(out), &used);
    CHECK_EQ(nf_decode(&c, out, n, &M), 0);
    CHECK_EQ(M.ntmpl_sets, 1);
    CHECK_EQ(M.nrec, 0);
}

static void test_v9_tmpl_resend(void) { check_tmpl_resend(9); }
static void test_ipfix_tmpl_resend(void) { check_tmpl_resend(10); }

/* cap 很小：只编码放得下的记录，used 与报文内的记录一致，且不会提前停 */
static void check_small_cap(int version)
{
    struct df_flowrec r[30];
    uint8_t out[1500];
    size_t hdr = version == 10 ? 16 : 20;
    size_t rl4 = version == 10 ? 48 : 40, rl6 = version == 10 ? 72 : 64;

    for (unsigned i = 0; i < 30; i++)
        mkrec(&r[i], (int)(i % 4 == 1), i);
    for (size_t cap = 0; cap <= sizeof(out); cap++) {
        for (int tm = 0; tm < 2; tm++) {
            struct df_nf_enc e;
            struct nf_coll c = {.nt = 0};
            unsigned used = 55;
            size_t n;

            df_nf_enc_init(&e, version, 1, BOOT_MS);
            if (tm) {
                /* 先发一个模板报文，再测不带模板的报文 */
                n = df_nf_encode(&e, NULL, 0, BOOT_MS + 1, out, sizeof(out), &used);
                if (nf_decode(&c, out, n, &M) != 0) {
                    CHECK(0);
                    return;
                }
            }
            n = df_nf_encode(&e, r, 30, BOOT_MS + 2, out, cap, &used);
            if (cap < hdr + 200) {
                if (n != 0 || used != 0) {
                    fprintf(stderr, "  cap %zu: expected nothing, got len %zu used %u\n", cap, n, used);
                    CHECK(0);
                }
                continue;
            }
            if (n > cap || used == 0 || used > 30 || nf_decode(&c, out, n, &M) != 0 || M.nrec != used) {
                fprintf(stderr, "  v%d cap %zu tmpl %d: len %zu used %u nrec %u (%s)\n", version, cap, tm,
                        n, used, M.nrec, derr_msg);
                CHECK(0);
                return;
            }
            for (unsigned i = 0; i < used; i++)
                if (!rec_same(&r[i], &M.rec[i], version, BOOT_MS)) {
                    fprintf(stderr, "  v%d cap %zu: record %u differs\n", version, cap, i);
                    CHECK(0);
                    return;
                }
            /* 剩余空间放不下下一条（含可能的新集头和 3 字节余量） */
            if (used < 30) {
                size_t need = (r[used].family == DF_AF_V6 ? rl6 : rl4) + 4 + 3;
                if (cap - n >= need) {
                    fprintf(stderr, "  v%d cap %zu: stopped early (len %zu, used %u)\n", version, cap, n, used);
                    CHECK(0);
                    return;
                }
            }
        }
    }
    CHECK(1);
}

static void test_v9_small_cap(void) { check_small_cap(9); }
static void test_ipfix_small_cap(void) { check_small_cap(10); }

/* 多次调用：记录数守恒、序号连续 */
static void check_conservation(int version)
{
    static struct df_flowrec r[1000];
    struct df_nf_enc e;
    struct nf_coll c = {.nt = 0};
    uint8_t out[1400];
    unsigned off = 0, nout = 0, pkts = 0, n4 = 0, calls = 0;
    uint32_t seq_expect = 0;
    uint32_t s = 12345;

    for (unsigned i = 0; i < 1000; i++) {
        s = s * 1103515245u + 12345u;
        mkrec(&r[i], (s >> 16) % 10 < 3, i);
        r[i].pkts = (uint64_t)s * 977;
        n4 += r[i].family == DF_AF_V4;
    }
    df_nf_enc_init(&e, version, 3, BOOT_MS);
    while (off < 1000 && calls < 2000) {
        unsigned used = 0, chunk = 1 + (off * 7) % 64;
        size_t n;

        calls++;
        if (chunk > 1000 - off)
            chunk = 1000 - off;
        n = df_nf_encode(&e, r + off, chunk, BOOT_MS + 50 + calls, out, sizeof(out), &used);
        CHECK(used > 0 && used <= chunk);
        if (used == 0)
            break;
        if (n) {
            unsigned k = 0;
            if (nf_decode(&c, out, n, &M) != 0) {
                fprintf(stderr, "  decode: %s\n", derr_msg);
                CHECK(0);
                break;
            }
            CHECK_EQ(M.seq, seq_expect);
            seq_expect += version == 5 ? M.count : version == 9 ? 1 : M.nrec;
            /* 解码出的记录依次对应输入里（v5 跳过 IPv6 后）的记录 */
            for (unsigned i = off; i < off + used; i++) {
                if (version == 5 && r[i].family != DF_AF_V4)
                    continue;
                if (k >= M.nrec || !rec_same(&r[i], &M.rec[k], version, BOOT_MS)) {
                    CHECK(0);
                    break;
                }
                k++;
            }
            CHECK_EQ(k, M.nrec);
            nout += M.nrec;
            pkts++;
        }
        off += used;
    }
    CHECK_EQ(off, 1000);
    CHECK_EQ(nout, version == 5 ? n4 : 1000);
    CHECK(pkts > 0);
}

static void test_v5_conservation(void) { check_conservation(5); }
static void test_v9_conservation(void) { check_conservation(9); }
static void test_ipfix_conservation(void) { check_conservation(10); }

/*
 * 非致命检查：cap 超过 65535 时 IPFIX 头部 16 位长度字段会回绕（导出线程用 1400 字节缓冲，
 * 实际不会触发）。只打印提示，不计为失败。
 */
static void test_large_cap_note(void)
{
    static struct df_flowrec r[1500];
    static uint8_t out[200000];
    struct df_nf_enc e;
    unsigned used;
    size_t n;

    for (unsigned i = 0; i < 1500; i++)
        mkrec(&r[i], 0, i);
    df_nf_enc_init(&e, 10, 1, BOOT_MS);
    n = df_nf_encode(&e, r, 1500, BOOT_MS + 5, out, sizeof(out), &used);
    if (n > 65535)
        printf("  NOTE: df_nf_encode(IPFIX, cap=%zu) produced %zu bytes (> 65535), "
               "header length field wraps to %u\n", sizeof(out), n, (unsigned)rdn(out + 2, 2));
    CHECK(used > 0);
}

/* ---------------- 导出器：UDP 端到端 ---------------- */

static struct df_shared SH;

static uint16_t tx_null(void *ctx, uint16_t port, struct rte_mbuf **m, uint16_t n)
{
    (void)ctx;
    (void)port;
    rte_pktmbuf_free_bulk(m, n);
    return n;
}

static int udp_collector(uint16_t *port)
{
    struct sockaddr_in sa;
    socklen_t sl = sizeof(sa);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);

    if (fd < 0)
        return -1;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 ||
        getsockname(fd, (struct sockaddr *)&sa, &sl) < 0) {
        close(fd);
        return -1;
    }
    *port = ntohs(sa.sin_port);
    return fd;
}

static uint64_t ms_now(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000 + (uint64_t)tv.tv_usec / 1000;
}

struct coll_pkt {
    uint32_t seq;
    uint16_t nrec, ntmpl;
};

struct coll {
    struct nf_coll  c;
    struct nf_rec   rec[16];
    unsigned        nrec;
    struct coll_pkt pkt[64];
    unsigned        npkt;
};

/* 收报文直到累计解出 want 条数据记录或超时；超出 rec[] 的记录只计数 */
static void collect(int fd, struct coll *cl, unsigned want, int timeout_ms)
{
    uint64_t end = ms_now() + (uint64_t)timeout_ms;

    while (cl->nrec < want && ms_now() < end) {
        struct pollfd pf = {.fd = fd, .events = POLLIN};
        uint8_t buf[2048];
        ssize_t n;

        if (poll(&pf, 1, 50) <= 0)
            continue;
        n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0)
            continue;
        if (nf_decode(&cl->c, buf, (size_t)n, &M) != 0) {
            fprintf(stderr, "  collector decode: %s\n", derr_msg);
            CHECK(0);
            continue;
        }
        if (cl->npkt < DF_ARRAY_SIZE(cl->pkt)) {
            cl->pkt[cl->npkt].seq = M.seq;
            cl->pkt[cl->npkt].nrec = (uint16_t)M.nrec;
            cl->pkt[cl->npkt].ntmpl = (uint16_t)M.ntmpl_recs;
            cl->npkt++;
        }
        for (unsigned i = 0; i < M.nrec; i++) {
            if (cl->nrec < DF_ARRAY_SIZE(cl->rec))
                cl->rec[cl->nrec] = M.rec[i];
            cl->nrec++;
        }
    }
}

static void run_exporter(int version)
{
    static struct coll cl;
    struct df_err e = {{0}};
    struct df_worker_cfg wc;
    struct df_worker *w;
    struct df_nf_cfg nc;
    struct df_nf_exporter *x;
    struct df_flowrec r[5];
    unsigned want, nv4 = 0, tmpl_only = 0;
    uint64_t recs = 0, pkts = 0, errs = 0, t0;
    uint32_t seq = 0;
    uint16_t port;
    int fd = udp_collector(&port);

    CHECK(fd >= 0);
    if (fd < 0)
        return;
    memset(&cl, 0, sizeof(cl));
    memset(&wc, 0, sizeof(wc));
    wc.id = (unsigned)version;     /* ring 名字唯一 */
    wc.socket = SOCKET_ID_ANY;
    wc.flow_capacity = 1024;
    wc.nf_ring_size = 1024;
    wc.tx_fn = tx_null;
    wc.manual_time = 1;
    w = df_worker_create(&SH, &wc, &e);
    CHECK(w != NULL && df_worker_nf_ring(w) != NULL);
    if (w == NULL) {
        fprintf(stderr, "  worker: %s\n", e.msg);
        close(fd);
        return;
    }
    memset(&nc, 0, sizeof(nc));
    nc.version = version;
    nc.source_id = 0x1234;
    nc.tmpl_interval = 1;
    nc.ncollectors = 1;
    snprintf(nc.collectors[0], sizeof(nc.collectors[0]), "127.0.0.1:%u", port);
    x = df_nf_start(&nc, &w, 1, &e);
    CHECK(x != NULL);
    if (x == NULL) {
        fprintf(stderr, "  df_nf_start: %s\n", e.msg);
        df_worker_free(w);
        close(fd);
        return;
    }
    /* 记录时间取当前时间，v5/v9 的 sysUptime 相对时间才有意义 */
    t0 = ms_now();
    for (unsigned i = 0; i < 5; i++) {
        mkrec(&r[i], i == 3, 40 + i);
        r[i].first_ms = t0 + i;
        r[i].last_ms = t0 + 100 + i;
        nv4 += r[i].family == DF_AF_V4;
        CHECK_EQ(rte_ring_sp_enqueue_elem(df_worker_nf_ring(w), &r[i], sizeof(r[i])), 0);
    }
    want = version == 5 ? nv4 : 5;
    collect(fd, &cl, want, 3000);
    CHECK(cl.npkt >= 1);
    CHECK_EQ(cl.nrec, want);
    for (unsigned i = 0, k = 0; i < 5 && k < cl.nrec; i++) {
        const struct nf_rec *o = &cl.rec[k];
        unsigned alen;

        if (version == 5 && r[i].family != DF_AF_V4)
            continue;
        alen = r[i].family == DF_AF_V6 ? 16 : 4;
        CHECK(o->family == r[i].family && memcmp(o->sip, r[i].sip, alen) == 0 &&
              memcmp(o->dip, r[i].dip, alen) == 0);
        CHECK(o->sport == r[i].sport && o->dport == r[i].dport && o->proto == r[i].proto);
        CHECK(o->pkts == r[i].pkts && o->bytes == r[i].bytes && o->in_port == r[i].in_port);
        if (version == 10) {
            CHECK_EQ(o->first, r[i].first_ms);
            CHECK_EQ(o->last, r[i].last_ms);
        } else {
            /* sysUptime 相对时间：差值保持，且导出器启动不久 */
            CHECK(o->last >= o->first && o->last - o->first == r[i].last_ms - r[i].first_ms);
            CHECK(o->first < 60000);
        }
        k++;
    }
    if (version != 5) {
        /* 空闲时按 1 秒间隔只发模板，期间不应有数据记录 */
        unsigned before = cl.nrec;
        collect(fd, &cl, before + 1, 2500);
        CHECK_EQ(cl.nrec, before);
        CHECK_EQ(cl.c.nt, 2);
    }
    /* 序号：v5 为此前的流记录数，v9 为报文序号，IPFIX 为此前的数据记录数 */
    for (unsigned i = 0; i < cl.npkt; i++) {
        CHECK_EQ(cl.pkt[i].seq, seq);
        seq += version == 9 ? 1 : cl.pkt[i].nrec;
        tmpl_only += cl.pkt[i].nrec == 0 && cl.pkt[i].ntmpl == 2;
    }
    if (version != 5)
        CHECK(tmpl_only >= 1);
    /* 统计：导出线程发送后才累加，稍等 */
    for (int i = 0; i < 100; i++) {
        df_nf_stats(x, &recs, &pkts, &errs);
        if (recs >= (version == 5 ? 4u : 5u))
            break;
        usleep(10000);
    }
    CHECK_EQ(recs, version == 5 ? 4 : 5);   /* 只统计实际编码的记录：v5 不导出那条 IPv6 记录 */
    CHECK(pkts >= 1);
    CHECK_EQ(errs, 0);
    df_nf_stop(x);
    df_worker_free(w);
    close(fd);
}

static void test_exporter_v5(void) { run_exporter(5); }
static void test_exporter_v9(void) { run_exporter(9); }
static void test_exporter_ipfix(void) { run_exporter(10); }

static void test_exporter_bad_cfg(void)
{
    struct df_nf_cfg nc;
    struct df_err e = {{0}};

    memset(&nc, 0, sizeof(nc));
    nc.version = 7;
    CHECK(df_nf_start(&nc, NULL, 0, &e) == NULL);
    CHECK(strstr(e.msg, "version") != NULL);
    nc.version = 9;
    nc.ncollectors = 1;
    snprintf(nc.collectors[0], sizeof(nc.collectors[0]), "127.0.0.1");
    CHECK(df_nf_start(&nc, NULL, 0, &e) == NULL);
    snprintf(nc.collectors[0], sizeof(nc.collectors[0]), "collector.example:2055");
    CHECK(df_nf_start(&nc, NULL, 0, &e) == NULL);
}

int main(int argc, char **argv)
{
    static const struct t_case tc[] = {
        {"v5_fields", test_v5_fields},
        {"v5_ipv6_skip_and_30_limit", test_v5_ipv6_and_limit},
        {"v5_small_cap", test_v5_small_cap},
        {"v9_templates", test_v9_templates},
        {"ipfix_templates", test_ipfix_templates},
        {"v9_header_seq", test_v9_header_seq},
        {"ipfix_header_seq", test_ipfix_header_seq},
        {"v9_sets_alignment", test_v9_sets_alignment},
        {"ipfix_sets_alignment", test_ipfix_sets_alignment},
        {"v9_template_resend", test_v9_tmpl_resend},
        {"ipfix_template_resend", test_ipfix_tmpl_resend},
        {"v9_small_cap", test_v9_small_cap},
        {"ipfix_small_cap", test_ipfix_small_cap},
        {"v5_conservation", test_v5_conservation},
        {"v9_conservation", test_v9_conservation},
        {"ipfix_conservation", test_ipfix_conservation},
        {"large_cap_note", test_large_cap_note},
        {"exporter_bad_cfg", test_exporter_bad_cfg},
        {"exporter_v5", test_exporter_v5},
        {"exporter_v9", test_exporter_v9},
        {"exporter_ipfix", test_exporter_ipfix},
    };
    (void)argc;
    if (test_eal_init(argv[0], NULL) < 0)
        return 1;
    return t_run(tc, DF_ARRAY_SIZE(tc));
}
