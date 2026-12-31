/* SPDX-License-Identifier: BSD-3-Clause */
/* 不依赖 DPDK 的模块：JSON、HTTP/TLS 提取、关键字引擎、信息规则、组合规则、掩码匹配 */
#include <stdlib.h>
#include <string.h>

#include "common/df_json.h"
#include "parse/df_parse.h"
#include "pktbuild.h"
#include "proto/df_proto.h"
#include "rule/df_combo.h"
#include "rule/df_info.h"
#include "rule/df_kw.h"
#include "rule/df_rule.h"
#include "test_main.h"
#include "tlsbuild.h"

int t_fail;
int t_checks;

/* ---------------- JSON ---------------- */

static void test_json_parse(void)
{
    const char *t = "{\"a\":1,\"b\":[true,false,null,-2.5e1,\"x\\u00e9\\ud83d\\ude00\\n\"],"
                    "\"c\":{\"d\":\"e\"},\"big\":9007199254740993}";
    char err[128];
    struct df_jdoc *d = df_json_parse(t, strlen(t), err, sizeof(err));
    const struct df_jval *r, *b;

    CHECK(d != NULL);
    if (d == NULL)
        return;
    r = df_json_root(d);
    CHECK_EQ(r->type, DF_JOBJ);
    CHECK_EQ(df_json_int(r, "a", 0), 1);
    b = df_json_get(r, "b");
    CHECK(b && b->type == DF_JARR && b->n == 5);
    CHECK_EQ(b->u.kids[0].type, DF_JTRUE);
    CHECK_EQ(b->u.kids[2].type, DF_JNULL);
    CHECK(b->u.kids[3].u.num == -25.0 && !b->u.kids[3].is_int);
    CHECK_STR(b->u.kids[4].u.str, "x\xc3\xa9\xf0\x9f\x98\x80\n");
    CHECK_STR(df_json_str(df_json_get(r, "c"), "d", NULL), "e");
    CHECK_EQ(df_json_int(r, "big", 0), 9007199254740993LL);   /* 超过 double 精度的整数要精确 */
    CHECK(df_json_get(r, "zz") == NULL);
    df_json_free(d);

    {
        static const char *bad[] = {"", "{", "[1,]", "{\"a\" 1}", "01", "\"\\x\"", "tru", "[1] 2",
                                    "\"\\ud800\"", "{\"a\":\"\x01\"}", "1.", "-"};
        for (size_t i = 0; i < DF_ARRAY_SIZE(bad); i++) {
            d = df_json_parse(bad[i], strlen(bad[i]), err, sizeof(err));
            CHECK(d == NULL);
            df_json_free(d);
        }
    }
    {
        /* 嵌套深度限制 */
        char deep[300];
        memset(deep, '[', 200);
        d = df_json_parse(deep, 200, err, sizeof(err));
        CHECK(d == NULL);
        CHECK(strstr(err, "deep") != NULL);
    }
}

static void test_json_write(void)
{
    struct df_jw w;
    char err[64];
    struct df_jdoc *d;

    df_jw_init(&w);
    df_jw_obj(&w);
    df_jw_kint(&w, "n", -3);
    df_jw_kstr(&w, "s", "q\"\\\x01");
    df_jw_key(&w, "arr");
    df_jw_arr(&w);
    df_jw_uint(&w, 1);
    df_jw_obj(&w);
    df_jw_kbool(&w, "t", 1);
    df_jw_obj_end(&w);
    df_jw_arr(&w);
    df_jw_arr_end(&w);
    df_jw_null(&w);
    df_jw_arr_end(&w);
    df_jw_obj_end(&w);
    CHECK_STR(w.buf, "{\"n\":-3,\"s\":\"q\\\"\\\\\\u0001\",\"arr\":[1,{\"t\":true},[],null]}");
    d = df_json_parse(w.buf, w.len, err, sizeof(err));
    CHECK(d != NULL);
    if (d)
        CHECK_STR(df_json_str(df_json_root(d), "s", NULL), "q\"\\\x01");
    df_json_free(d);
    df_jw_free(&w);
}

/* ---------------- HTTP / TLS ---------------- */

static int http(const char *s, struct df_http_info *o)
{
    return df_http_parse((const uint8_t *)s, (uint32_t)strlen(s), o);
}

static void test_http(void)
{
    struct df_http_info o;

    CHECK_EQ(http("GET /a/b?x=1 HTTP/1.1\r\nUser-Agent: t\r\nhOsT:  WWW.Example.COM.:8080 \r\n\r\n", &o),
             DF_PX_FOUND);
    CHECK_STR(o.host, "www.example.com");
    CHECK_STR(o.url, "www.example.com/a/b?x=1");
    CHECK_EQ(http("POST http://Proxy.Test/p HTTP/1.1\r\n\r\n", &o), DF_PX_FOUND);
    CHECK_STR(o.host, "proxy.test");
    CHECK_STR(o.url, "proxy.test/p");
    CHECK_EQ(http("CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n", &o), DF_PX_FOUND);
    CHECK_STR(o.host, "[2001:db8::1]");
    CHECK_EQ(http("GET / HTTP/1.1\r\nAccept: */*\r\n", &o), DF_PX_MORE);       /* 头部未完 */
    CHECK_EQ(http("GET /very-long-path", &o), DF_PX_MORE);                     /* 请求行未完 */
    CHECK_EQ(http("GE", &o), DF_PX_MORE);
    CHECK_EQ(http("GET / HTTP/1.0\r\n\r\n", &o), DF_PX_NONE);                  /* 没有 Host */
    CHECK_EQ(http("HELLO world\r\n", &o), DF_PX_NONE);
    CHECK_EQ(http("GET / FTP/1.0\r\nHost: a\r\n\r\n", &o), DF_PX_NONE);
    CHECK_EQ(http("GET  HTTP/1.1\r\n", &o), DF_PX_NONE);
}

static void test_tls(void)
{
    uint8_t buf[8192];
    char sni[256];
    uint16_t sl;
    uint32_t need, n;

    n = tls_client_hello(buf, "Api.Example.ORG.", 0);
    CHECK_EQ(df_tls_sni(buf, n, sni, &sl, &need), DF_PX_FOUND);
    CHECK_STR(sni, "api.example.org");

    /* 大 ClientHello（约 1.9KB，模拟 X25519MLKEM768），分段到达 */
    n = tls_client_hello(buf, "pq.example.net", 1700);
    CHECK(n > 1800);
    CHECK_EQ(df_tls_sni(buf, 1448, sni, &sl, &need), DF_PX_MORE);
    CHECK_EQ(need, n);
    CHECK_EQ(df_tls_sni(buf, n, sni, &sl, &need), DF_PX_FOUND);
    CHECK_STR(sni, "pq.example.net");

    n = tls_client_hello(buf, "", 10);                 /* 没有 SNI */
    CHECK_EQ(df_tls_sni(buf, n, sni, &sl, &need), DF_PX_NONE);
    CHECK_EQ(df_tls_sni((const uint8_t *)"\x17\x03\x03\x00\x10", 5, sni, &sl, &need), DF_PX_NONE);

    /* 每个前缀长度都不能越界，且结果只能是 MORE 或 FOUND */
    n = tls_client_hello(buf, "x.y", 64);
    for (uint32_t i = 1; i < n; i++) {
        uint8_t *h = malloc(i);
        int r;
        memcpy(h, buf, i);
        r = df_tls_sni(h, i, sni, &sl, &need);
        CHECK(r == DF_PX_MORE);
        free(h);
    }
}

/* ---------------- 关键字引擎 ---------------- */

struct hits {
    uint32_t n;
    uint32_t id[64];
};

static int on_hit(uint32_t id, const void *opaque, void *c)
{
    (void)opaque;
    struct hits *h = c;
    if (h->n < 64)
        h->id[h->n++] = id;
    return 0;
}

static int has(const struct hits *h, uint32_t id)
{
    for (uint32_t i = 0; i < h->n; i++)
        if (h->id[i] == id)
            return 1;
    return 0;
}

static void test_kw_regex(void)
{
    uint8_t v[3] = {0x41, 0xa5, 0x00}, m[3] = {0xff, 0xf0, 0x00};
    struct df_kw_pat p = {.id = 1, .len = 3, .val = v, .mask = m};
    char re[256];

    df_kw_to_regex(&p, re, sizeof(re));
    CHECK_STR(re, "\\x41[\\xa0-\\xaf].");
    m[1] = 0x01;   /* 只要求最低位为 1：128 个不连续值 */
    CHECK(df_kw_to_regex(&p, NULL, 0) > 128 * 4);
}

static void kw_semantics(int engine)
{
    static const uint8_t ff[8] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    uint8_t nib_v[2] = {0x12, 0x30}, nib_m[2] = {0xff, 0xf0};
    struct df_kw_pat pats[] = {
        {.id = 10, .base = 0, .mode = DF_KM_FIXED, .len = 4, .off_lo = 2, .val = (const uint8_t *)"ABCD", .mask = ff},
        {.id = 11, .base = 0, .mode = DF_KM_WINDOW, .len = 3, .off_lo = 5, .off_hi = 8, .val = (const uint8_t *)"XYZ", .mask = ff},
        {.id = 12, .base = 0, .mode = DF_KM_ANY, .len = 5, .val = (const uint8_t *)"hello", .mask = ff},
        {.id = 13, .base = 0, .mode = DF_KM_ANY, .len = 2, .val = nib_v, .mask = nib_m},
        {.id = 14, .base = 1, .mode = DF_KM_ANY, .len = 1, .val = (const uint8_t *)"Q", .mask = ff},
        /* 首字节为 0 的字面量（Hyperscan 字面量接口会把它当成空串） */
        {.id = 15, .base = 0, .mode = DF_KM_WINDOW, .len = 3, .off_lo = 0, .off_hi = 40,
         .val = (const uint8_t *)"\0ZZ", .mask = ff},
    };
    struct df_err e;
    struct df_kw_db *db = df_kw_build(pats, DF_ARRAY_SIZE(pats), 2, engine, &e);
    struct hits h;
    const uint8_t d1[] = "__ABCDXYZ__hello\x12\x3f";

    CHECK(db != NULL);
    if (db == NULL) {
        fprintf(stderr, "  build: %s\n", e.msg);
        return;
    }
    CHECK_EQ(df_kw_bufs(db), 3);
    CHECK_EQ(df_kw_limit(db, 1), UINT32_MAX);
    h.n = 0;
    df_kw_scan(db, 1, 0, d1, sizeof(d1) - 1, on_hit, &h);
    CHECK(has(&h, 10));     /* ABCD 起点 2 */
    CHECK(has(&h, 11));     /* XYZ 起点 6，在窗口 [5,8] 内 */
    CHECK(has(&h, 12));
    CHECK(has(&h, 13));     /* 0x12 0x3f 满足 0x30/0xf0 */
    CHECK(!has(&h, 14));    /* 只在缓冲区 1 */
    {
        const uint8_t d2[] = "_ABCD";           /* ABCD 起点 1：固定偏移不匹配 */
        h.n = 0;
        df_kw_scan(db, 0, 0, d2, sizeof(d2) - 1, on_hit, &h);
        CHECK(!has(&h, 10));
    }
    {
        const uint8_t d3[] = "....." "XYZ";     /* 起点 5 */
        const uint8_t d4[] = "........." "XYZ"; /* 起点 9，超出窗口 */
        h.n = 0;
        df_kw_scan(db, 0, 0, d3, sizeof(d3) - 1, on_hit, &h);
        CHECK(has(&h, 11));
        h.n = 0;
        df_kw_scan(db, 0, 0, d4, sizeof(d4) - 1, on_hit, &h);
        CHECK(!has(&h, 11));
    }
    {
        const uint8_t d6[] = "ab\0ZZcd";        /* 起点 2，含 0 字节 */
        h.n = 0;
        df_kw_scan(db, 0, 0, d6, sizeof(d6) - 1, on_hit, &h);
        CHECK(has(&h, 15));
    }
    {
        const uint8_t d5[] = "hellohello";      /* 同一模式只报告一次 */
        h.n = 0;
        df_kw_scan(db, 0, 0, d5, sizeof(d5) - 1, on_hit, &h);
        CHECK_EQ(h.n, 1);
    }
    df_kw_free(db);
    /* 全零掩码的模式要被拒绝 */
    {
        uint8_t z = 0;
        struct df_kw_pat bad = {.id = 1, .len = 1, .val = &z, .mask = &z};
        CHECK(df_kw_build(&bad, 1, 1, engine, &e) == NULL);
    }
}

static void test_kw_builtin(void) { kw_semantics(DF_KWE_BUILTIN); }

/* ARM 上的 Vectorscan 有已知的编译崩溃，设置 DF_TEST_VECTORSCAN=1 才测 */
static int hs_testable(void)
{
#if defined(__aarch64__)
    return df_kw_hs_available() && getenv("DF_TEST_VECTORSCAN") != NULL;
#else
    return df_kw_hs_available();
#endif
}

static void test_kw_hyperscan(void)
{
    if (!hs_testable()) {
        printf("  (hyperscan not compiled in, skipped)\n");
        return;
    }
    kw_semantics(DF_KWE_HYPERSCAN);
}

/* 命中集合（按模式 id 置位，重复报告不影响结果） */
struct hset {
    uint32_t n;
    uint8_t  bits[512];
};

static int on_set(uint32_t id, const void *opaque, void *c)
{
    struct hset *h = c;
    (void)opaque;
    if (id < sizeof(h->bits) * 8 && !(h->bits[id / 8] & (1u << (id % 8)))) {
        h->bits[id / 8] |= (uint8_t)(1u << (id % 8));
        h->n++;
    }
    return 0;
}

/* 内置引擎与 Hyperscan 的差分测试：随机模式、随机数据，命中集合必须一致 */
static void test_kw_differential(void)
{
    enum { NP = 400, NBUF = 300 };
    struct df_kw_pat *pats;
    uint8_t *store;
    struct df_kw_db *a, *b;
    struct df_err e;
    uint64_t s = 12345;
    unsigned mismatches = 0, total_hits = 0;

    if (!hs_testable()) {
        printf("  (hyperscan not compiled in, skipped)\n");
        return;
    }
    pats = calloc(NP, sizeof(*pats));
    store = malloc(NP * 2 * 16);
#define RND() (s ^= s << 13, s ^= s >> 7, s ^= s << 17, s)
    for (int i = 0; i < NP; i++) {
        uint8_t *v = store + i * 32, *m = v + 16;
        pats[i].id = (uint32_t)i + 1;
        pats[i].len = (uint16_t)(1 + RND() % 6);
        pats[i].mode = (uint8_t)(RND() % 3);
        pats[i].off_lo = (uint16_t)(RND() % 20);
        pats[i].off_hi = (uint16_t)(pats[i].off_lo + RND() % 20);
        for (int j = 0; j < pats[i].len; j++) {
            v[j] = (uint8_t)('a' + RND() % 4);      /* 小字母表，提高命中率 */
            m[j] = RND() % 5 == 0 ? (uint8_t)(0xf0 | (RND() & 0x0f)) : 0xff;
        }
        m[0] = 0xff;
        pats[i].val = v;
        pats[i].mask = m;
    }
    a = df_kw_build(pats, NP, 1, DF_KWE_BUILTIN, &e);
    b = df_kw_build(pats, NP, 1, DF_KWE_HYPERSCAN, &e);
    CHECK(a && b);
    for (int t = 0; a && b && t < NBUF; t++) {
        uint8_t d[64];
        struct hset ha, hb;
        uint32_t n = (uint32_t)(RND() % sizeof(d));
        for (uint32_t j = 0; j < n; j++)
            d[j] = (uint8_t)('a' + RND() % 4);
        memset(&ha, 0, sizeof(ha));
        memset(&hb, 0, sizeof(hb));
        df_kw_scan(a, 0, 0, d, n, on_set, &ha);
        df_kw_scan(b, 0, 0, d, n, on_set, &hb);
        if (memcmp(ha.bits, hb.bits, sizeof(ha.bits)) != 0)
            mismatches++;
        total_hits += ha.n;
    }
    printf("  %d buffers, %u distinct hits (builtin vs hyperscan)\n", NBUF, total_hits);
#undef RND
    CHECK_EQ(mismatches, 0);
    df_kw_free(a);
    df_kw_free(b);
    free(pats);
    free(store);
}

/* ---------------- 信息规则 ---------------- */

static void on_info(uint32_t ridx, void *c) { on_hit(ridx, NULL, c); }

static void test_info(void)
{
    struct df_info_in in[] = {
        {.ridx = 1, .kind = DF_IK_HOST, .match = DF_IM_EXACT, .pat = "www.a.com"},
        {.ridx = 2, .kind = DF_IK_HOST, .match = DF_IM_SUFFIX, .pat = "a.com"},
        {.ridx = df_ridx(1, 7), .kind = DF_IK_HOST, .match = DF_IM_SUFFIX, .pat = "a.com"},  /* 另一用户 */
        {.ridx = 3, .kind = DF_IK_SNI, .match = DF_IM_EXACT, .pat = "www.a.com"},
        {.ridx = 4, .kind = DF_IK_URL, .match = DF_IM_EXACT, .pat = "a.com/x"},
        {.ridx = 5, .kind = DF_IK_URL, .match = DF_IM_PREFIX, .pat = "a.com/api/"},
        {.ridx = 6, .kind = DF_IK_URL, .match = DF_IM_SUBSTR, .pat = ".exe"},
    };
    struct df_err e;
    struct df_info_db *db;
    struct hits h;

    for (size_t i = 0; i < DF_ARRAY_SIZE(in); i++)
        in[i].len = (uint16_t)strlen(in[i].pat);
    db = df_info_build(in, DF_ARRAY_SIZE(in), 1, DF_KWE_AUTO, &e);
    CHECK(db != NULL);
    if (db == NULL)
        return;
    CHECK_EQ(df_info_count(db, DF_IK_HOST), 3);

    h.n = 0;
    df_info_match_name(db, DF_IK_HOST, "www.a.com", 9, on_info, &h);
    CHECK(h.n == 3 && has(&h, 1) && has(&h, 2) && has(&h, df_ridx(1, 7)));
    h.n = 0;
    df_info_match_name(db, DF_IK_HOST, "a.com", 5, on_info, &h);     /* 后缀通配不含自身 */
    CHECK_EQ(h.n, 0);
    h.n = 0;
    df_info_match_name(db, DF_IK_HOST, "x.y.a.com", 9, on_info, &h);
    CHECK(h.n == 2 && has(&h, 2));
    h.n = 0;
    df_info_match_name(db, DF_IK_HOST, "xa.com", 6, on_info, &h);    /* 不是子域名 */
    CHECK_EQ(h.n, 0);
    h.n = 0;
    df_info_match_name(db, DF_IK_SNI, "www.a.com", 9, on_info, &h);  /* SNI 与 HOST 分开 */
    CHECK(h.n == 1 && has(&h, 3));

    h.n = 0;
    df_info_match_url(db, 0, "a.com/x", 7, on_info, &h);
    CHECK(h.n == 1 && has(&h, 4));
    h.n = 0;
    df_info_match_url(db, 0, "a.com/api/v1/f.exe", 18, on_info, &h);
    CHECK(h.n == 2 && has(&h, 5) && has(&h, 6));
    h.n = 0;
    df_info_match_url(db, 0, "b.com/a.com/api/", 16, on_info, &h);   /* 前缀必须从头匹配 */
    CHECK_EQ(h.n, 0);
    df_info_free(db);
}

/* ---------------- 组合规则与掩码匹配 ---------------- */

static void mask_any(struct df_mask_spec *m)
{
    memset(m, 0, sizeof(*m));
    m->sport_hi = m->dport_hi = 0xffff;
    m->vlan_hi = 0xffff;
    m->plen_hi = 0xffff;
}

static struct df_pkt_meta PM;
static struct pb PB;

static void mk_pkt(uint16_t dport, uint16_t vlan, const char *payload)
{
    pb_init(&PB);
    if (vlan) {
        pb_eth(&PB, 0x8100);
        pb_vlan(&PB, vlan, 0x0800);
    } else {
        pb_eth(&PB, 0x0800);
    }
    pb_ipv4(&PB, 6, 0x0a000001, 0x0a000002);
    pb_tcp(&PB, 40000, dport, 0x18, 0);
    pb_payload(&PB, payload);
    pb_finish(&PB);
    df_parse(PB.b, (uint16_t)PB.n, NULL, &PM);
}

static void test_mask_match(void)
{
    struct df_mask_spec m;

    mask_any(&m);
    mk_pkt(80, 0, "abc");
    CHECK(df_mask_match(&m, &PM, 1, PB.b));
    m.family = DF_AF_V4;
    m.dip[0] = 10; m.dip_mask[0] = 0xff;
    m.dport_lo = m.dport_hi = 80;
    m.proto = 6; m.proto_mask = 0xff;
    CHECK(df_mask_match(&m, &PM, 1, PB.b));
    m.dport_lo = m.dport_hi = 81;
    CHECK(!df_mask_match(&m, &PM, 1, PB.b));
    m.dport_lo = 0; m.dport_hi = 0xffff;
    m.sip[3] = 2; m.sip_mask[3] = 0xff;        /* 源 10.x.x.2：只有反向匹配 */
    CHECK(!df_mask_match(&m, &PM, 1, PB.b));
    m.bidir = 1;
    m.dip[0] = 10;
    CHECK(df_mask_match(&m, &PM, 1, PB.b));
    m.bidir = 0;
    m.sip_mask[3] = 0;

    m.wide = 1;
    m.vlan_lo = m.vlan_hi = 100;
    CHECK(!df_mask_match(&m, &PM, 1, PB.b));
    mk_pkt(80, 100, "abc");
    CHECK(df_mask_match(&m, &PM, 1, PB.b));
    m.plen_lo = 4;
    CHECK(!df_mask_match(&m, &PM, 1, PB.b));
    m.plen_lo = 3;
    m.tcpf = 0x02; m.tcpf_mask = 0x02;         /* 要求 SYN */
    CHECK(!df_mask_match(&m, &PM, 1, PB.b));
    m.tcpf = 0x08; m.tcpf_mask = 0x08;         /* PSH */
    CHECK(df_mask_match(&m, &PM, 1, PB.b));
    m.smac[1] = 0x66; m.smac_mask[1] = 0xff;
    CHECK(df_mask_match(&m, &PM, 1, PB.b));
    m.smac[1] = 0x67;
    CHECK(!df_mask_match(&m, &PM, 1, PB.b));
}

static void on_combo(uint32_t ridx, void *c) { on_hit(ridx, NULL, c); }

static void test_combo(void)
{
    static struct df_combo_spec c1, c2, c3;
    struct df_combo_in in[2];
    struct df_err e;
    struct df_combo_db *db;
    struct hits h;
    uint32_t atoms[2];

    /* c1 = KW(101) && dport==80 && !HOST(102) */
    c1.ncond = 3;
    c1.cond[0].type = DF_CT_KW; c1.cond[0].atom = 101;
    c1.cond[1].type = DF_CT_MASK; mask_any(&c1.cond[1].u.m);
    c1.cond[1].u.m.dport_lo = c1.cond[1].u.m.dport_hi = 80;
    c1.cond[2].type = DF_CT_HOST; c1.cond[2].atom = 102; c1.cond[2].neg = 1;
    /* c2 = HOST(102) && KW(101) */
    c2.ncond = 2;
    c2.cond[0].type = DF_CT_HOST; c2.cond[0].atom = 102;
    c2.cond[1].type = DF_CT_KW; c2.cond[1].atom = 101;
    in[0].ridx = 1000; in[0].spec = &c1;
    in[1].ridx = 2000; in[1].spec = &c2;
    db = df_combo_build(in, 2, &e);
    CHECK(db != NULL);
    if (db == NULL)
        return;

    mk_pkt(80, 0, "x");
    atoms[0] = 101;
    h.n = 0;
    df_combo_eval(db, atoms, 1, &PM, 1, PB.b, on_combo, &h);
    CHECK(h.n == 1 && has(&h, 1000));
    atoms[1] = 102;
    h.n = 0;
    df_combo_eval(db, atoms, 2, &PM, 1, PB.b, on_combo, &h);
    CHECK(h.n == 1 && has(&h, 2000));
    mk_pkt(81, 0, "x");
    h.n = 0;
    df_combo_eval(db, atoms, 1, &PM, 1, PB.b, on_combo, &h);
    CHECK_EQ(h.n, 0);
    df_combo_free(db);

    /* 只有否定条件或只有掩码条件的组合规则要被拒绝 */
    c3.ncond = 2;
    c3.cond[0].type = DF_CT_KW; c3.cond[0].atom = 101; c3.cond[0].neg = 1;
    c3.cond[1].type = DF_CT_MASK; mask_any(&c3.cond[1].u.m);
    in[0].spec = &c3;
    CHECK(df_combo_build(in, 1, &e) == NULL);
    CHECK(strstr(e.msg, "positive") != NULL);
}

int main(void)
{
    static const struct t_case tc[] = {
        {"json_parse", test_json_parse},
        {"json_write", test_json_write},
        {"http", test_http},
        {"tls", test_tls},
        {"kw_regex", test_kw_regex},
        {"kw_builtin", test_kw_builtin},
        {"kw_hyperscan", test_kw_hyperscan},
        {"kw_differential", test_kw_differential},
        {"info", test_info},
        {"mask_match", test_mask_match},
        {"combo", test_combo},
    };
    return t_run(tc, DF_ARRAY_SIZE(tc));
}
