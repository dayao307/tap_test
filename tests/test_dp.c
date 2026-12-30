/* SPDX-License-Identifier: BSD-3-Clause */
/* 依赖 DPDK 的模块：精确五元组表、ACL（与线性扫描做差分） */
#include <stdlib.h>
#include <string.h>

#include <rte_acl.h>
#include <rte_rcu_qsbr.h>
#include <rte_malloc.h>

#include "parse/df_parse.h"
#include "pktbuild.h"
#include "rule/df_acl.h"
#include "rule/df_exact.h"
#include "rule/df_rule.h"
#include "test_env.h"
#include "test_main.h"

int t_fail;
int t_checks;

static uint64_t rs = 0x243f6a8885a308d3ull;
static uint64_t rnd(void)
{
    rs ^= rs << 13;
    rs ^= rs >> 7;
    rs ^= rs << 17;
    return rs;
}

static struct df_key5 key4(uint32_t sip, uint32_t dip, uint16_t sp, uint16_t dp, uint8_t proto)
{
    struct df_key5 k;
    memset(&k, 0, sizeof(k));
    k.family = DF_AF_V4;
    k.proto = proto;
    k.sport = sp;
    k.dport = dp;
    df_wr32(k.sip, sip);
    df_wr32(k.dip, dip);
    return k;
}

static void test_exact(void)
{
    struct df_err e;
    size_t sz = rte_rcu_qsbr_get_memsize(4);
    struct rte_rcu_qsbr *qs = rte_zmalloc(NULL, sz, 64);
    struct df_exact *x;
    struct df_key5 k1 = key4(0x01020304, 0x05060708, 1000, 80, 6), k2 = k1, k6;
    const struct df_key5 *keys[3];
    const struct df_xslot *out[3];
    uint32_t n4, n6;

    rte_rcu_qsbr_init(qs, 4);
    x = df_exact_create("tx", 1000, 100, qs, SOCKET_ID_ANY, &e);
    CHECK(x != NULL);
    if (x == NULL)
        return;
    k2.dport = 81;
    memset(&k6, 0, sizeof(k6));
    k6.family = DF_AF_V6;
    k6.proto = 17;
    k6.sip[15] = 1;
    k6.dip[15] = 2;
    k6.sport = 53;
    k6.dport = 53;

    CHECK_EQ(df_exact_set(x, &k1, 0, 11, &e), 0);
    CHECK_EQ(df_exact_set(x, &k1, 2, df_ridx(2, 5), &e), 0);   /* 同一 key 第二个用户 */
    CHECK_EQ(df_exact_set(x, &k6, 1, df_ridx(1, 9), &e), 0);
    CHECK_EQ(df_exact_get(x, &k1, 0), 11);
    CHECK_EQ(df_exact_get(x, &k1, 2), df_ridx(2, 5));
    CHECK_EQ(df_exact_get(x, &k1, 1), 0);
    CHECK_EQ(df_exact_get(x, &k2, 0), 0);
    df_exact_counts(x, &n4, &n6);
    CHECK(n4 == 1 && n6 == 1);

    keys[0] = &k1;
    keys[1] = &k2;
    keys[2] = &k6;
    df_exact_lookup(x, keys, 3, out);
    CHECK(out[0] != NULL && out[0]->r[0] == 11 && out[0]->r[2] == df_ridx(2, 5));
    CHECK(out[1] == NULL);
    CHECK(out[2] != NULL && out[2]->r[1] == df_ridx(1, 9));

    /* 清掉一个用户后 key 仍在；两个都清掉后 key 删除 */
    CHECK_EQ(df_exact_set(x, &k1, 0, 0, &e), 0);
    CHECK_EQ(df_exact_get(x, &k1, 2), df_ridx(2, 5));
    CHECK_EQ(df_exact_set(x, &k1, 2, 0, &e), 0);
    df_exact_counts(x, &n4, &n6);
    CHECK_EQ(n4, 0);
    df_exact_lookup(x, keys, 1, out);
    CHECK(out[0] == NULL);

    /* 填满：容量 1000（+25% 余量），反复增删不能泄漏槽位 */
    for (int round = 0; round < 3; round++) {
        int ok = 0;
        for (uint32_t i = 0; i < 1200; i++) {
            struct df_key5 k = key4(0x0a000000 + i, 0x0b000000, 1, 2, 17);
            ok += df_exact_set(x, &k, 0, i + 1, &e) == 0;
        }
        CHECK(ok >= 1200);
        for (uint32_t i = 0; i < 1200; i++) {
            struct df_key5 k = key4(0x0a000000 + i, 0x0b000000, 1, 2, 17);
            CHECK_EQ(df_exact_set(x, &k, 0, 0, &e), 0);
        }
        df_exact_counts(x, &n4, &n6);
        CHECK_EQ(n4, 0);
    }
    df_exact_free(x);
    rte_free(qs);
}

/* ---------------- ACL 差分测试 ---------------- */

static void mask_any(struct df_mask_spec *m)
{
    memset(m, 0, sizeof(*m));
    m->sport_hi = m->dport_hi = 0xffff;
    m->vlan_hi = 0xffff;
    m->plen_hi = 0xffff;
}

static void rand_prefix(uint8_t *ip, uint8_t *mask, unsigned alen)
{
    unsigned plen = (unsigned)(rnd() % (alen * 8 + 1));
    for (unsigned i = 0; i < alen; i++) {
        unsigned bits = plen > i * 8 ? (plen - i * 8 >= 8 ? 8 : plen - i * 8) : 0;
        mask[i] = (uint8_t)(bits ? 0xff << (8 - bits) : 0);
        ip[i] = (uint8_t)((i == 0 ? 10 : rnd() % 4) & mask[i]);
    }
}

static void rand_rule(struct df_mask_spec *m)
{
    mask_any(m);
    switch (rnd() % 3) {
    case 0: m->family = DF_AF_V4; break;
    case 1: m->family = DF_AF_V6; break;
    default: break;
    }
    if (m->family) {
        unsigned alen = m->family == DF_AF_V4 ? 4 : 16;
        rand_prefix(m->sip, m->sip_mask, alen);
        rand_prefix(m->dip, m->dip_mask, alen);
    }
    if (rnd() % 2) {
        m->proto = rnd() % 2 ? 6 : 17;
        m->proto_mask = 0xff;
    }
    if (rnd() % 2) {
        m->dport_lo = (uint16_t)(rnd() % 4);
        m->dport_hi = (uint16_t)(m->dport_lo + rnd() % 3);
    }
    if (rnd() % 4 == 0) {
        m->sport_lo = (uint16_t)(rnd() % 4);
        m->sport_hi = (uint16_t)(m->sport_lo + rnd() % 2);
    }
    m->bidir = rnd() % 4 == 0;
    if (rnd() % 3 == 0) {
        m->wide = 1;
        if (rnd() % 2) {
            m->vlan_lo = (uint16_t)(rnd() % 3);
            m->vlan_hi = (uint16_t)(m->vlan_lo + rnd() % 2);
        }
        if (rnd() % 2) {
            m->plen_lo = (uint16_t)(rnd() % 3);
            m->plen_hi = (uint16_t)(m->plen_lo + rnd() % 3);
        }
        if (rnd() % 2) {
            m->tcpf = (uint8_t)rnd();
            m->tcpf_mask = 0x12;
        }
        if (rnd() % 3 == 0) {
            m->smac[5] = (uint8_t)(rnd() % 2 ? 0xaa : 0xab);
            m->smac_mask[5] = 0xff;
        }
        if (rnd() % 4 == 0) {
            m->etype = 0x0800;
            m->etype_mask = 0xffff;
        }
    }
}

static void rand_pkt(struct pb *p)
{
    unsigned fam = (unsigned)(rnd() % 5);   /* 0,1: v4  2,3: v6  4: 非 IP */
    unsigned vlan = (unsigned)(rnd() % 3);
    uint16_t et = fam < 2 ? 0x0800 : fam < 4 ? 0x86DD : 0x0806;

    pb_init(p);
    if (vlan) {
        pb_eth(p, 0x8100);
        pb_vlan(p, (uint16_t)vlan, et);
    } else {
        pb_eth(p, et);
    }
    if (fam == 4) {
        pb_zeros(p, (uint32_t)(rnd() % 3));
        pb_finish(p);
        return;
    }
    if (fam < 2) {
        pb_ipv4(p, rnd() % 2 ? 6 : 17, 0x0a000000 | (uint32_t)(rnd() % 4) << 16 | (uint32_t)(rnd() % 4),
                0x0a000000 | (uint32_t)(rnd() % 4));
    } else {
        pb_ipv6(p, rnd() % 2 ? 6 : 17, (uint8_t)(rnd() % 4), (uint8_t)(rnd() % 4));
        /* pb_ipv6 写的地址是 2001::x；为了和规则里的 10/8 前缀碰撞，把首字节改成 10 */
        p->b[p->n - 40 + 8] = 10;
        p->b[p->n - 40 + 24] = 10;
    }
    if (p->b[p->n - (fam < 2 ? 20 : 40) + (fam < 2 ? 9 : 6)] == 6)
        pb_tcp(p, (uint16_t)(rnd() % 4), (uint16_t)(rnd() % 4), (uint8_t)rnd(), 0);
    else
        pb_udp(p, (uint16_t)(rnd() % 4), (uint16_t)(rnd() % 4));
    pb_zeros(p, (uint32_t)(rnd() % 4));
    pb_finish(p);
    p->b[6 + 5] = rnd() % 2 ? 0xaa : 0xab;     /* 源 MAC 末字节 */
}

static void test_acl_differential(void)
{
    enum { NR = 3000, NP = 4000 };
    static struct df_mask_spec spec[NR];
    static struct df_acl_in in[DF_ACL_NK][NR];
    uint32_t nin[DF_ACL_NK] = {0};
    struct df_acl_set *ctx[DF_ACL_NK] = {0};
    static struct df_rule_meta meta[NR + 1];
    struct df_err e;
    unsigned bad = 0, hits = 0;

    for (uint32_t i = 0; i < NR; i++) {
        unsigned kinds;
        rand_rule(&spec[i]);
        kinds = df_acl_kinds_of(&spec[i]);
        for (unsigned k = 0; k < DF_ACL_NK; k++)
            if (kinds & (1u << k)) {
                in[k][nin[k]].ridx = i + 1;
                in[k][nin[k]].prio = (uint32_t)(rnd() % 1000) * NR + i;   /* 优先级互不相同 */
                in[k][nin[k]].s = &spec[i];
                nin[k]++;
            }
    }
    /* 同一规则在不同上下文里必须用同一个优先级 */
    {
        static uint32_t prio[NR];
        for (uint32_t i = 0; i < NR; i++)
            prio[i] = (uint32_t)(rnd() % 1000) * NR + i;
        for (unsigned k = 0; k < DF_ACL_NK; k++)
            for (uint32_t j = 0; j < nin[k]; j++)
                in[k][j].prio = prio[in[k][j].ridx - 1];
        for (uint32_t i = 0; i < NR; i++)
            meta[i + 1].prio = prio[i];
    }
    for (unsigned k = 0; k < DF_ACL_NK; k++) {
        char name[32];
        snprintf(name, sizeof(name), "tacl%u", k);
        ctx[k] = df_acl_build(k, name, in[k], nin[k], 0, SOCKET_ID_ANY, &e);
        CHECK(ctx[k] != NULL || nin[k] == 0);
        if (ctx[k] == NULL && nin[k])
            fprintf(stderr, "  build %u: %s\n", k, e.msg);
    }

    for (int t = 0; t < NP; t++) {
        struct pb p;
        struct df_pkt_meta m;
        uint32_t want = 0, want_prio = UINT32_MAX, got = 0, got_prio = UINT32_MAX;
        unsigned kl[2], nk = 0;

        rand_pkt(&p);
        df_parse(p.b, (uint16_t)p.n, NULL, &m);
        for (uint32_t i = 0; i < NR; i++) {
            if (!df_mask_match(&spec[i], &m, 1, p.b))
                continue;
            /* 用 N4 表里登记的优先级（各表一致） */
            for (unsigned k = 0; k < DF_ACL_NK; k++)
                for (uint32_t j = 0; j < nin[k]; j++)
                    if (in[k][j].ridx == i + 1) {
                        if (in[k][j].prio < want_prio) {
                            want_prio = in[k][j].prio;
                            want = i + 1;
                        }
                        k = DF_ACL_NK;
                        break;
                    }
        }
        if (m.key_inner.family == DF_AF_V4) {
            kl[nk++] = DF_ACL_N4;
            kl[nk++] = DF_ACL_W4;
        } else if (m.key_inner.family == DF_AF_V6) {
            kl[nk++] = DF_ACL_N6;
            kl[nk++] = DF_ACL_W6;
        } else {
            kl[nk++] = DF_ACL_L2;
        }
        for (unsigned j = 0; j < nk; j++) {
            uint8_t buf[DF_ACL_INBUF];
            const uint8_t *d = buf;
            uint32_t r = 0;
            if (ctx[kl[j]] == NULL)
                continue;
            df_acl_fill(kl[j], &m, 1, p.b, buf);
            df_acl_classify(ctx[kl[j]], &d, &r, 1, meta);
            if (r) {
                uint32_t pr = UINT32_MAX;
                for (uint32_t q = 0; q < nin[kl[j]]; q++)
                    if (in[kl[j]][q].ridx == r)
                        pr = in[kl[j]][q].prio;
                if (pr < got_prio) {
                    got_prio = pr;
                    got = r;
                }
            }
        }
        hits += want != 0;
        if (got != want) {
            if (bad < 5)
                fprintf(stderr, "  pkt %d: acl=%u linear=%u\n", t, got, want);
            bad++;
        }
    }
    CHECK_EQ(bad, 0);
    CHECK(hits > NP / 4);   /* 确认测试有足够多的命中 */
    printf("  %u rules, %u packets, %u matched; sub-contexts:", NR, NP, hits);
    for (unsigned k = 0; k < DF_ACL_NK; k++)
        printf(" %u", ctx[k] ? ctx[k]->n : 0);
    printf("\n");
    for (unsigned k = 0; k < DF_ACL_NK; k++)
        df_acl_free(ctx[k]);
}

int main(int argc, char **argv)
{
    static const struct t_case tc[] = {
        {"exact", test_exact},
        {"acl_differential", test_acl_differential},
    };
    (void)argc;
    if (test_eal_init(argv[0], NULL) < 0)
        return 1;
    return t_run(tc, DF_ARRAY_SIZE(tc));
}
