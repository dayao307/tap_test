/* SPDX-License-Identifier: BSD-3-Clause */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <rte_acl.h>
#include <rte_errno.h>

#include "rule/df_acl.h"

#define MAXF 20

struct fdef {
    uint8_t type, size, idx;
    uint8_t off;
};

struct layout {
    uint8_t     nf;
    uint8_t     len;
    struct fdef f[MAXF];
};

static struct layout layouts[DF_ACL_NK];

static void add_f(struct layout *l, uint8_t type, uint8_t size, uint8_t idx, uint8_t off)
{
    struct fdef *f = &l->f[l->nf++];
    f->type = type;
    f->size = size;
    f->idx = idx;
    f->off = off;
}

static void add_wide(struct layout *l, uint8_t b, uint8_t i)
{
    add_f(l, RTE_ACL_FIELD_TYPE_RANGE, 2, i, b);              /* vlan */
    add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 2, i, b + 2);        /* ethertype */
    add_f(l, RTE_ACL_FIELD_TYPE_RANGE, 2, i + 1, b + 4);      /* 载荷长度 */
    add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 1, i + 1, b + 6);    /* TCP 标志 */
    add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 1, i + 1, b + 7);    /* 填充 */
    add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 4, i + 2, b + 8);    /* smac[0..3] */
    add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 4, i + 3, b + 12);   /* dmac[0..3] */
    add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 2, i + 4, b + 16);   /* smac[4..5] */
    add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 2, i + 4, b + 18);   /* dmac[4..5] */
    l->len = b + 20;
}

static void layouts_init(void)
{
    static int done;
    struct layout *l;

    if (done)
        return;
    for (int k = 0; k < DF_ACL_NK; k++) {
        l = &layouts[k];
        memset(l, 0, sizeof(*l));
        add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 1, 0, 0);       /* proto */
        if (k == DF_ACL_N6 || k == DF_ACL_W6) {
            for (int i = 0; i < 4; i++)
                add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 4, (uint8_t)(1 + i), (uint8_t)(4 + 4 * i));
            for (int i = 0; i < 4; i++)
                add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 4, (uint8_t)(5 + i), (uint8_t)(20 + 4 * i));
            add_f(l, RTE_ACL_FIELD_TYPE_RANGE, 2, 9, 36);
            add_f(l, RTE_ACL_FIELD_TYPE_RANGE, 2, 9, 38);
            l->len = 40;
            if (k == DF_ACL_W6)
                add_wide(l, 40, 10);
        } else {
            add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 4, 1, 4);
            add_f(l, RTE_ACL_FIELD_TYPE_BITMASK, 4, 2, 8);
            add_f(l, RTE_ACL_FIELD_TYPE_RANGE, 2, 3, 12);
            add_f(l, RTE_ACL_FIELD_TYPE_RANGE, 2, 3, 14);
            l->len = 16;
            if (k != DF_ACL_N4)
                add_wide(l, 16, 4);
        }
    }
    done = 1;
}

uint32_t df_acl_input_len(unsigned kind)
{
    layouts_init();
    return kind < DF_ACL_NK ? layouts[kind].len : 0;
}

static int tuple_any(const struct df_mask_spec *s)
{
    return s->family == 0 && s->proto_mask == 0 && s->sport_lo == 0 && s->sport_hi == 0xffff &&
           s->dport_lo == 0 && s->dport_hi == 0xffff;
}

unsigned df_acl_kinds_of(const struct df_mask_spec *s)
{
    unsigned k;

    if (s->wide)
        k = s->family == DF_AF_V4 ? 1u << DF_ACL_W4
          : s->family == DF_AF_V6 ? 1u << DF_ACL_W6
          : (1u << DF_ACL_W4) | (1u << DF_ACL_W6);
    else
        k = s->family == DF_AF_V4 ? 1u << DF_ACL_N4
          : s->family == DF_AF_V6 ? 1u << DF_ACL_N6
          : (1u << DF_ACL_N4) | (1u << DF_ACL_N6);
    if (tuple_any(s))
        k |= 1u << DF_ACL_L2;
    return k;
}

static void set_bm(struct rte_acl_field *f, uint8_t size, const uint8_t *v, const uint8_t *m)
{
    switch (size) {
    case 1: f->value.u8 = v[0] & m[0]; f->mask_range.u8 = m[0]; break;
    case 2: f->value.u16 = df_rd16(v) & df_rd16(m); f->mask_range.u16 = df_rd16(m); break;
    default: f->value.u32 = df_rd32(v) & df_rd32(m); f->mask_range.u32 = df_rd32(m); break;
    }
}

static void set_range(struct rte_acl_field *f, uint16_t lo, uint16_t hi)
{
    f->value.u16 = lo;
    f->mask_range.u16 = hi;
}

/* 填一条 ACL 规则；swap 为 1 时交换源/目的（双向规则的反向） */
static void fill_rule(unsigned kind, struct rte_acl_rule *r, const struct df_acl_in *in, int swap)
{
    const struct df_mask_spec *s = in->s;
    const struct layout *l = &layouts[kind];
    const uint8_t *sip = swap ? s->dip : s->sip, *sipm = swap ? s->dip_mask : s->sip_mask;
    const uint8_t *dip = swap ? s->sip : s->dip, *dipm = swap ? s->sip_mask : s->dip_mask;
    uint16_t splo = swap ? s->dport_lo : s->sport_lo, sphi = swap ? s->dport_hi : s->sport_hi;
    uint16_t dplo = swap ? s->sport_lo : s->dport_lo, dphi = swap ? s->sport_hi : s->dport_hi;
    static const uint8_t zero[16];
    unsigned f = 0;
    int v6 = kind == DF_ACL_N6 || kind == DF_ACL_W6;
    uint8_t b[2], bm[2];

    r->data.category_mask = 1;
    r->data.priority = (int32_t)(RTE_ACL_MAX_PRIORITY - in->prio);
    r->data.userdata = in->ridx;

    set_bm(&r->field[f++], 1, &s->proto, &s->proto_mask);
    if (s->family == 0) {           /* 不限地址 */
        sip = sipm = dip = dipm = zero;
    }
    for (int i = 0; i < (v6 ? 4 : 1); i++)
        set_bm(&r->field[f++], 4, sip + 4 * i, sipm + 4 * i);
    for (int i = 0; i < (v6 ? 4 : 1); i++)
        set_bm(&r->field[f++], 4, dip + 4 * i, dipm + 4 * i);
    set_range(&r->field[f++], splo, sphi);
    set_range(&r->field[f++], dplo, dphi);
    if (f == l->nf)
        return;
    set_range(&r->field[f++], s->vlan_lo, s->vlan_hi);
    df_wr16(b, s->etype);
    df_wr16(bm, s->etype_mask);
    set_bm(&r->field[f++], 2, b, bm);
    set_range(&r->field[f++], s->plen_lo, s->plen_hi);
    set_bm(&r->field[f++], 1, &s->tcpf, &s->tcpf_mask);
    set_bm(&r->field[f++], 1, zero, zero);
    set_bm(&r->field[f++], 4, s->smac, s->smac_mask);
    set_bm(&r->field[f++], 4, s->dmac, s->dmac_mask);
    set_bm(&r->field[f++], 2, s->smac + 4, s->smac_mask + 4);
    set_bm(&r->field[f++], 2, s->dmac + 4, s->dmac_mask + 4);
}

/* 编译一个上下文；返回 0 成功，-E2BIG 表示规则太复杂需要拆分，其他为错误 */
static int build_one(unsigned kind, const char *name, const struct df_acl_in *rules, uint32_t n,
                     size_t max_size, int socket, struct rte_acl_ctx **out, struct df_err *e)
{
    const struct layout *l = &layouts[kind];
    struct rte_acl_param ap;
    struct rte_acl_config cfg;
    struct rte_acl_ctx *ctx;
    uint32_t nr = 0, rsz;
    uint8_t *buf;
    int rc;

    for (uint32_t i = 0; i < n; i++)
        nr += rules[i].s->bidir ? 2 : 1;
    rsz = RTE_ACL_RULE_SZ(l->nf);
    buf = calloc(nr, rsz);
    if (buf == NULL) {
        DF_ERRF(e, "out of memory");
        return -ENOMEM;
    }
    nr = 0;
    for (uint32_t i = 0; i < n; i++) {
        fill_rule(kind, (struct rte_acl_rule *)(buf + (size_t)nr++ * rsz), &rules[i], 0);
        if (rules[i].s->bidir)
            fill_rule(kind, (struct rte_acl_rule *)(buf + (size_t)nr++ * rsz), &rules[i], 1);
    }

    memset(&ap, 0, sizeof(ap));
    ap.name = name;
    ap.socket_id = socket;
    ap.rule_size = rsz;
    ap.max_rule_num = nr;
    ctx = rte_acl_create(&ap);
    if (ctx == NULL) {
        DF_ERRF(e, "rte_acl_create(%s) failed: %s", name, rte_strerror(rte_errno));
        free(buf);
        return -ENOMEM;
    }
    rc = rte_acl_add_rules(ctx, (const struct rte_acl_rule *)buf, nr);
    free(buf);
    if (rc != 0) {
        DF_ERRF(e, "rte_acl_add_rules(%s) failed: %d", name, rc);
        rte_acl_free(ctx);
        return rc;
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.num_categories = 1;
    cfg.num_fields = l->nf;
    for (unsigned i = 0; i < l->nf; i++) {
        cfg.defs[i].type = l->f[i].type;
        cfg.defs[i].size = l->f[i].size;
        cfg.defs[i].field_index = (uint8_t)i;
        cfg.defs[i].input_index = l->f[i].idx;
        cfg.defs[i].offset = l->f[i].off;
    }
    cfg.max_size = max_size;
    rc = rte_acl_build(ctx, &cfg);
    if (rc != 0) {
        rte_acl_free(ctx);
        if (n > 1)
            return -E2BIG;
        DF_ERRF(e, "ACL build failed: %s", rte_strerror(-rc));
        return rc;
    }
    *out = ctx;
    return 0;
}

static uint32_t field_sig(const struct df_mask_spec *s)
{
    uint32_t g = 0;
    int i;

    g |= (s->proto_mask != 0) << 0;
    for (i = 0; i < 16; i++)
        g |= (uint32_t)(s->sip_mask[i] != 0) << 1 | (uint32_t)(s->dip_mask[i] != 0) << 2;
    g |= (s->sport_lo != 0 || s->sport_hi != 0xffff) << 3;
    g |= (s->dport_lo != 0 || s->dport_hi != 0xffff) << 4;
    g |= (uint32_t)s->bidir << 5;
    if (s->wide) {
        g |= (s->vlan_lo != 0 || s->vlan_hi != 0xffff) << 6;
        g |= (s->etype_mask != 0) << 7;
        g |= (s->plen_lo != 0 || s->plen_hi != 0xffff) << 8;
        g |= (s->tcpf_mask != 0) << 9;
        for (i = 0; i < 6; i++)
            g |= (uint32_t)(s->smac_mask[i] != 0) << 10 | (uint32_t)(s->dmac_mask[i] != 0) << 11;
    }
    return g;
}

static int cmp_sig(const void *a, const void *b)
{
    const struct df_acl_in *x = a, *y = b;
    uint32_t gx = field_sig(x->s), gy = field_sig(y->s);

    if (gx != gy)
        return gx < gy ? -1 : 1;
    return x->prio < y->prio ? -1 : x->prio > y->prio;
}

static int build_rec(struct df_acl_set *set, unsigned kind, const char *name,
                     const struct df_acl_in *rules, uint32_t n, size_t max_size, int socket,
                     struct df_err *e)
{
    char nm[RTE_ACL_NAMESIZE];
    int rc;

    if (set->n >= DF_ACL_MAX_SPLIT) {
        DF_ERRF(e, "ACL rules too complex: more than %d sub-contexts needed", DF_ACL_MAX_SPLIT);
        return -E2BIG;
    }
    snprintf(nm, sizeof(nm), "%s_%u", name, set->n);
    rc = build_one(kind, nm, rules, n, max_size, socket, &set->ctx[set->n], e);
    if (rc == 0) {
        set->n++;
        return 0;
    }
    if (rc != -E2BIG)
        return rc;
    rc = build_rec(set, kind, name, rules, n / 2, max_size, socket, e);
    if (rc == 0)
        rc = build_rec(set, kind, name, rules + n / 2, n - n / 2, max_size, socket, e);
    return rc;
}

struct df_acl_set *df_acl_build(unsigned kind, const char *name, const struct df_acl_in *rules,
                                uint32_t n, size_t max_size, int socket, struct df_err *e)
{
    struct df_acl_set *set;
    struct df_acl_in *sorted;
    int rc;

    layouts_init();
    if (kind >= DF_ACL_NK || n == 0)
        return NULL;
    set = calloc(1, sizeof(*set));
    sorted = malloc(sizeof(*sorted) * n);
    if (set == NULL || sorted == NULL) {
        DF_ERRF(e, "out of memory");
        free(set);
        free(sorted);
        return NULL;
    }
    memcpy(sorted, rules, sizeof(*sorted) * n);
    qsort(sorted, n, sizeof(*sorted), cmp_sig);
    rc = build_rec(set, kind, name, sorted, n, max_size, socket, e);
    free(sorted);
    if (rc != 0) {
        df_acl_free(set);
        return NULL;
    }
    set->nrules = n;
    return set;
}

void df_acl_free(struct df_acl_set *set)
{
    if (set == NULL)
        return;
    for (uint32_t i = 0; i < set->n; i++)
        rte_acl_free(set->ctx[i]);
    free(set);
}

void df_acl_fill(unsigned kind, const struct df_pkt_meta *m, int inner, const uint8_t *pkt,
                 uint8_t *buf)
{
    const struct df_key5 *k = df_match_key(m, inner);
    uint8_t b;

    memset(buf, 0, layouts[kind].len);
    buf[0] = k->proto;
    if (kind == DF_ACL_N6 || kind == DF_ACL_W6) {
        memcpy(buf + 4, k->sip, 16);
        memcpy(buf + 20, k->dip, 16);
        df_wr16(buf + 36, k->sport);
        df_wr16(buf + 38, k->dport);
        b = 40;
    } else {
        memcpy(buf + 4, k->sip, 4);
        memcpy(buf + 8, k->dip, 4);
        df_wr16(buf + 12, k->sport);
        df_wr16(buf + 14, k->dport);
        b = 16;
    }
    if (kind == DF_ACL_N4 || kind == DF_ACL_N6)
        return;
    {
        uint16_t off, len;

        df_wr16(buf + b, m->nvlan ? m->vlan_id[0] : 0);
        df_wr16(buf + b + 2, m->l2_proto);
        df_match_payload(m, inner, &off, &len);
        df_wr16(buf + b + 4, len);
        buf[b + 6] = df_match_tcpf(m, inner);
        if (m->nhdr && m->hdr[0].type == DF_HDR_ETH) {
            memcpy(buf + b + 8, pkt + 6, 4);
            memcpy(buf + b + 12, pkt, 4);
            memcpy(buf + b + 16, pkt + 10, 2);
            memcpy(buf + b + 18, pkt + 4, 2);
        }
    }
}

void df_acl_classify(const struct df_acl_set *set, const uint8_t **data, uint32_t *results,
                     uint32_t n, const struct df_rule_meta *meta)
{
    uint32_t tmp[64];

    rte_acl_classify(set->ctx[0], data, results, n, 1);
    for (uint32_t c = 1; c < set->n; c++) {
        for (uint32_t off = 0; off < n; off += 64) {
            uint32_t m = n - off < 64 ? n - off : 64;
            rte_acl_classify(set->ctx[c], data + off, tmp, m, 1);
            for (uint32_t i = 0; i < m; i++) {
                uint32_t r = tmp[i], *o = &results[off + i];
                if (r && (*o == 0 || meta[df_ridx_local(r)].prio < meta[df_ridx_local(*o)].prio))
                    *o = r;
            }
        }
    }
}
