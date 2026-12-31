/* SPDX-License-Identifier: BSD-3-Clause */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <rte_malloc.h>
#include <rte_rcu_qsbr.h>

#include "ctrl/df_store.h"
#include "rule/df_acl.h"
#include "rule/df_combo.h"
#include "rule/df_exact.h"
#include "rule/df_info.h"
#include "rule/df_kw.h"

#define D_ACL_ALL ((1u << DF_ACL_NK) - 1)
#define D_KW      (1u << 5)
#define D_INFO    (1u << 6)
#define D_COMBO   (1u << 7)

#define ID_EMPTY 0u
#define ID_TOMB  0xffffffffu

/* rec.flags */
#define REC_COUNTED  0x01   /* 计入 count[type]（每个 rule_id 只计一次） */
#define REC_REPL_NEW 0x02   /* 暂存替换的新版本（state ADD），link 指向旧版本 */
#define REC_REPL_OLD 0x04   /* 被暂存替换的旧版本（state DEL，仍在生效），link 指向新版本 */

struct rec {
    uint32_t rule_id;
    uint32_t prio;
    uint32_t parent;        /* 原子：所属组合规则的下标 */
    uint32_t link;          /* 暂存替换：新旧版本互相指向（下标），0 表示没有 */
    uint16_t action;
    uint8_t  type;
    uint8_t  state;
    uint8_t  atom_type;     /* 原子：DF_CT_KW/HOST/SNI/URL */
    uint8_t  flags;         /* REC_* */
    uint8_t  pad[2];
    union {
        struct df_exact_spec x;
        void *spec;         /* MASK/KW/INFO/COMBO 规格；原子指向父规则里的条件 */
    } u;
};

struct idmap {
    uint32_t *key, *val;
    uint32_t  mask, n, tomb;
};

struct cuser {
    uint32_t      max;
    struct rec   *recs;
    uint32_t     *freel, nfree;
    uint32_t     *pend, npend;
    struct idmap  map;
    uint32_t      count[DF_RT_NTYPES];
    uint32_t      n4, n6;
    uint32_t      nact;
    uint64_t     *act_hash;
    char          encap_name[DF_MAX_ENCAPS + 1][32];
    uint32_t      dirty;
    uint32_t      staged;
};

struct df_store {
    struct df_shared    *sh;
    struct df_store_cfg  cfg;
    struct cuser         u[DF_MAX_USER];
    uint64_t             commits;
    uint64_t             last_build_us;
    uint32_t             seq;
};

/* ---------------- rule_id -> 下标 ---------------- */

static uint32_t idh(uint32_t k) { return k * 0x9E3779B1u; }

static int idmap_init(struct idmap *m, uint32_t max)
{
    uint32_t cap = 64;
    while (cap < max * 2)
        cap <<= 1;
    m->key = calloc(cap, sizeof(uint32_t));
    m->val = calloc(cap, sizeof(uint32_t));
    m->mask = cap - 1;
    m->n = m->tomb = 0;
    return m->key && m->val ? 0 : -1;
}

static uint32_t idmap_get(const struct idmap *m, uint32_t k)
{
    for (uint32_t i = idh(k) & m->mask;; i = (i + 1) & m->mask) {
        if (m->key[i] == k)
            return m->val[i];
        if (m->key[i] == ID_EMPTY)
            return 0;
    }
}

static void idmap_rehash(struct idmap *m)
{
    struct idmap n;
    if (idmap_init(&n, (m->mask + 1) / 2) < 0)
        return;
    for (uint32_t i = 0; i <= m->mask; i++)
        if (m->key[i] != ID_EMPTY && m->key[i] != ID_TOMB) {
            uint32_t j = idh(m->key[i]) & n.mask;
            while (n.key[j] != ID_EMPTY)
                j = (j + 1) & n.mask;
            n.key[j] = m->key[i];
            n.val[j] = m->val[i];
            n.n++;
        }
    free(m->key);
    free(m->val);
    *m = n;
}

static void idmap_put(struct idmap *m, uint32_t k, uint32_t v)
{
    uint32_t i = idh(k) & m->mask, t = UINT32_MAX;

    for (;; i = (i + 1) & m->mask) {
        if (m->key[i] == k) {
            m->val[i] = v;
            return;
        }
        if (m->key[i] == ID_TOMB && t == UINT32_MAX)
            t = i;
        if (m->key[i] == ID_EMPTY)
            break;
    }
    if (t != UINT32_MAX) {
        i = t;
        m->tomb--;
    }
    m->key[i] = k;
    m->val[i] = v;
    m->n++;
}

static void idmap_del(struct idmap *m, uint32_t k)
{
    for (uint32_t i = idh(k) & m->mask;; i = (i + 1) & m->mask) {
        if (m->key[i] == k) {
            m->key[i] = ID_TOMB;
            m->n--;
            m->tomb++;
            if (m->tomb > (m->mask + 1) / 4)
                idmap_rehash(m);
            return;
        }
        if (m->key[i] == ID_EMPTY)
            return;
    }
}

/* ---------------- 创建 ---------------- */

struct df_store *df_store_create(struct df_shared *sh, const struct df_store_cfg *c, struct df_err *e)
{
    struct df_store *s = calloc(1, sizeof(*s));
    const struct df_store_limits *l = &c->lim;

    if (s == NULL) {
        DF_ERRF(e, "out of memory");
        return NULL;
    }
    s->sh = sh;
    s->cfg = *c;
    if (c->nusers == 0 || c->nusers > DF_MAX_USER) {
        DF_ERRF(e, "users must be 1..%d", DF_MAX_USER);
        goto fail;
    }
    for (unsigned u = 0; u < c->nusers; u++) {
        struct cuser *cu = &s->u[u];
        struct df_user_sh *us = &sh->u[u];

        {
            /*
             * 非精确规则的暂存替换在提交前新旧两个版本同时存在，另留 25% 的下标余量；
             * 精确规则原地替换，不需要余量。
             */
            uint64_t staged = (uint64_t)l->mask + l->kw + l->host + l->url + l->sni +
                              (uint64_t)l->combo * (DF_COMBO_MAX_COND + 1);
            uint64_t max = (uint64_t)l->exact4 + l->exact6 + staged + staged / 4 + 64;
            cu->max = max > DF_RIDX_MASK ? DF_RIDX_MASK + 1u : (uint32_t)max;
        }
        if (cu->max > DF_RIDX_MASK) {
            DF_ERRF(e, "user %u: too many rules", u);
            goto fail;
        }
        cu->recs = calloc((size_t)cu->max + 1, sizeof(struct rec));
        cu->freel = malloc(sizeof(uint32_t) * cu->max);
        cu->pend = malloc(sizeof(uint32_t) * cu->max);
        cu->act_hash = calloc(DF_MAX_ACTIONS, sizeof(uint64_t));
        if (!cu->recs || !cu->freel || !cu->pend || !cu->act_hash || idmap_init(&cu->map, cu->max) < 0) {
            DF_ERRF(e, "out of memory for user %u", u);
            goto fail;
        }
        for (uint32_t i = cu->max; i >= 1; i--)
            cu->freel[cu->nfree++] = i;

        us->max_rules = cu->max;
        us->meta = rte_zmalloc_socket("df_meta", sizeof(struct df_rule_meta) * ((size_t)cu->max + 1),
                                      64, c->socket);
        us->cnt = rte_zmalloc_socket("df_cnt", sizeof(struct df_rule_cnt) * ((size_t)cu->max + 1),
                                     64, c->socket);
        us->act = rte_zmalloc_socket("df_act", sizeof(struct df_action) * DF_MAX_ACTIONS, 64, c->socket);
        us->encap = rte_zmalloc_socket("df_encap", sizeof(struct df_encap) * (DF_MAX_ENCAPS + 1), 64,
                                       c->socket);
        if (!us->meta || !us->cnt || !us->act || !us->encap) {
            DF_ERRF(e, "out of hugepage memory for user %u (%u rules)", u, cu->max);
            goto fail;
        }
        for (uint32_t i = 0; i <= cu->max; i++)
            us->meta[i].prio = DF_PRIO_NONE;
        cu->nact = 1;                      /* act[0] = 丢弃 */
        us->enabled = 1;
    }
    sh->nusers = c->nusers;
    if (sh->rt == NULL) {
        sh->rt = calloc(1, sizeof(struct df_rt));
        if (sh->rt == NULL) {
            DF_ERRF(e, "out of memory");
            goto fail;
        }
    }
    return s;
fail:
    df_store_free(s);
    return NULL;
}

static void rt_free_all(struct df_rt *rt)
{
    if (rt == NULL)
        return;
    for (unsigned u = 0; u < DF_MAX_USER; u++)
        for (unsigned k = 0; k < DF_ACL_NK; k++)
            df_acl_free(rt->acl[u][k]);
    df_kw_free(rt->kw);
    df_info_free(rt->info);
    df_combo_free(rt->combo);
    free(rt);
}

void df_store_free(struct df_store *s)
{
    if (s == NULL)
        return;
    for (unsigned u = 0; u < DF_MAX_USER; u++) {
        struct cuser *cu = &s->u[u];
        struct df_user_sh *us = &s->sh->u[u];

        if (cu->recs)
            for (uint32_t i = 1; i <= cu->max; i++)
                if (cu->recs[i].state != DF_RS_FREE && cu->recs[i].type != DF_RT_EXACT &&
                    cu->recs[i].type != DF_RT_ATOM)
                    free(cu->recs[i].u.spec);
        free(cu->recs);
        free(cu->freel);
        free(cu->pend);
        free(cu->act_hash);
        free(cu->map.key);
        free(cu->map.val);
        rte_free(us->meta);
        rte_free(us->cnt);
        rte_free(us->act);
        rte_free(us->encap);
        memset(us, 0, sizeof(*us));
    }
    rt_free_all(s->sh->rt);
    s->sh->rt = NULL;
    free(s);
}

/* ---------------- 工具 ---------------- */

/* ACL 结果缓存失效（ACL 重编译后） */
static void gen_bump(struct df_store *s, unsigned u)
{
    __atomic_fetch_add(&s->sh->u[u].gen, 1, __ATOMIC_RELEASE);
}

/* 精确五元组结果缓存失效（精确规则增删、改五元组后）；不影响 ACL 结果缓存 */
static void xgen_bump(struct df_store *s, unsigned u)
{
    __atomic_fetch_add(&s->sh->u[u].xgen, 1, __ATOMIC_RELEASE);
}

static void rcu_sync(struct df_store *s)
{
    if (s->sh->qs)
        rte_rcu_qsbr_synchronize(s->sh->qs, RTE_QSBR_THRID_INVALID);
}

static uint32_t alloc_idx(struct df_store *s, unsigned u)
{
    struct cuser *cu = &s->u[u];
    struct df_rule_meta *mt;
    uint32_t i;

    if (cu->nfree == 0 && cu->npend) {
        /* 等待宽限期后回收已删除规则的下标 */
        rcu_sync(s);
        while (cu->npend)
            cu->freel[cu->nfree++] = cu->pend[--cu->npend];
    }
    if (cu->nfree == 0)
        return 0;
    i = cu->freel[--cu->nfree];
    mt = &s->sh->u[u].meta[i];
    mt->inc++;
    return i;
}

static void free_idx_later(struct df_store *s, unsigned u, uint32_t i)
{
    struct cuser *cu = &s->u[u];
    cu->pend[cu->npend++] = i;
}

static int intern_action(struct df_store *s, unsigned u, const struct df_action *a, struct df_err *e)
{
    struct cuser *cu = &s->u[u];
    struct df_user_sh *us = &s->sh->u[u];
    uint64_t h = df_hash64(a, sizeof(*a), 0);

    if (a->verdict == DF_V_DROP)
        return 0;
    for (uint32_t i = 1; i < cu->nact; i++)
        if (cu->act_hash[i] == h && memcmp(&us->act[i], a, sizeof(*a)) == 0)
            return (int)i;
    if (cu->nact >= DF_MAX_ACTIONS) {
        DF_ERRF(e, "too many distinct actions (max %d)", DF_MAX_ACTIONS);
        return -1;
    }
    us->act[cu->nact] = *a;
    cu->act_hash[cu->nact] = h;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    return (int)cu->nact++;
}

static int check_action(const struct df_store *s, unsigned u, const struct df_action *a, struct df_err *e)
{
    const struct df_shared *sh = s->sh;

    if (a->verdict != DF_V_FWD)
        return 0;
    if (a->out_is_group ? a->out >= sh->ngroups : a->out >= sh->nports) {
        DF_ERRF(e, "action: output %s %u does not exist", a->out_is_group ? "group" : "port", a->out);
        return -1;
    }
    if (a->encap && (a->encap > DF_MAX_ENCAPS || sh->u[u].encap[a->encap].len == 0)) {
        DF_ERRF(e, "action: encap %u does not exist", a->encap);
        return -1;
    }
    return 0;
}

static uint32_t type_limit(const struct df_store *s, uint8_t type, uint8_t family)
{
    const struct df_store_limits *l = &s->cfg.lim;
    switch (type) {
    case DF_RT_EXACT: return family == DF_AF_V6 ? l->exact6 : l->exact4;
    case DF_RT_MASK: return l->mask;
    case DF_RT_KW: return l->kw;
    case DF_RT_HOST: return l->host;
    case DF_RT_URL: return l->url;
    case DF_RT_SNI: return l->sni;
    case DF_RT_COMBO: return l->combo;
    default: return 0;
    }
}

uint32_t df_store_limit(const struct df_store *s, unsigned u, uint8_t type, uint8_t family)
{
    (void)u;
    return type_limit(s, type, family);
}

static size_t spec_size(uint8_t type)
{
    switch (type) {
    case DF_RT_MASK: return sizeof(struct df_mask_spec);
    case DF_RT_KW: return sizeof(struct df_kw_spec);
    case DF_RT_HOST: case DF_RT_URL: case DF_RT_SNI: return sizeof(struct df_info_spec);
    case DF_RT_COMBO: return sizeof(struct df_combo_spec);
    default: return 0;
    }
}

static uint32_t dirty_of(const struct rec *r)
{
    switch (r->type) {
    case DF_RT_MASK: return df_acl_kinds_of(r->u.spec);
    case DF_RT_KW: return D_KW;
    case DF_RT_HOST: case DF_RT_URL: case DF_RT_SNI: return D_INFO;
    case DF_RT_COMBO: {
        const struct df_combo_spec *c = r->u.spec;
        uint32_t d = D_COMBO;
        for (unsigned i = 0; i < c->ncond; i++)
            d |= c->cond[i].type == DF_CT_KW ? D_KW
               : c->cond[i].type == DF_CT_MASK ? 0 : D_INFO;
        return d;
    }
    default: return 0;
    }
}

static void exact_keys(const struct df_exact_spec *x, struct df_key5 *k1, struct df_key5 *k2)
{
    memset(k1, 0, sizeof(*k1));
    k1->family = x->family;
    k1->proto = x->proto;
    k1->sport = x->sport;
    k1->dport = x->dport;
    memcpy(k1->sip, x->sip, 16);
    memcpy(k1->dip, x->dip, 16);
    *k2 = *k1;
    memcpy(k2->sip, x->dip, 16);
    memcpy(k2->dip, x->sip, 16);
    k2->sport = x->dport;
    k2->dport = x->sport;
}

/* ---------------- 增删 ---------------- */

static int add_exact(struct df_store *s, unsigned u, const struct df_rule_in *r, int act,
                     struct df_err *e)
{
    struct cuser *cu = &s->u[u];
    struct df_user_sh *us = &s->sh->u[u];
    struct df_key5 k1, k2;
    uint32_t i, ridx, other;
    struct rec *rc;
    int same;

    if (r->u.x.family != DF_AF_V4 && r->u.x.family != DF_AF_V6) {
        DF_ERRF(e, "exact rule needs IPv4 or IPv6 addresses");
        return -EINVAL;
    }
    if ((r->u.x.family == DF_AF_V4 ? cu->n4 : cu->n6) >= type_limit(s, DF_RT_EXACT, r->u.x.family)) {
        DF_ERRF(e, "IPv%u exact rule limit %u reached", r->u.x.family,
                type_limit(s, DF_RT_EXACT, r->u.x.family));
        return -ENOSPC;
    }
    exact_keys(&r->u.x, &k1, &k2);
    same = memcmp(&k1, &k2, sizeof(k1)) == 0;
    other = df_exact_get(s->sh->exact, &k1, u);
    if (!other && r->u.x.bidir && !same)
        other = df_exact_get(s->sh->exact, &k2, u);
    if (other) {
        DF_ERRF(e, "five-tuple already used by rule %u", us->meta[df_ridx_local(other)].rule_id);
        return -EEXIST;
    }
    i = alloc_idx(s, u);
    if (i == 0) {
        DF_ERRF(e, "rule table full");
        return -ENOSPC;
    }
    ridx = df_ridx(u, i);
    rc = &cu->recs[i];
    memset(rc, 0, sizeof(*rc));
    rc->rule_id = r->rule_id;
    rc->prio = r->prio;
    rc->action = (uint16_t)act;
    rc->type = DF_RT_EXACT;
    rc->state = DF_RS_LIVE;
    rc->flags = REC_COUNTED;
    rc->u.x = r->u.x;
    us->meta[i].prio = r->prio;
    us->meta[i].rule_id = r->rule_id;
    us->meta[i].action = (uint16_t)act;
    us->meta[i].type = DF_RT_EXACT;
    __atomic_store_n(&us->meta[i].flags, DF_RMF_ACTIVE, __ATOMIC_RELEASE);
    if (df_exact_set(s->sh->exact, &k1, u, ridx, e) < 0)
        goto undo;
    if (r->u.x.bidir && !same && df_exact_set(s->sh->exact, &k2, u, ridx, e) < 0) {
        df_exact_set(s->sh->exact, &k1, u, 0, NULL);
        goto undo;
    }
    idmap_put(&cu->map, r->rule_id, i);
    cu->count[DF_RT_EXACT]++;
    if (r->u.x.family == DF_AF_V4)
        cu->n4++;
    else
        cu->n6++;
    us->has_exact = 1;
    xgen_bump(s, u);
    return 0;
undo:
    us->meta[i].flags = 0;
    us->meta[i].prio = DF_PRIO_NONE;
    rc->state = DF_RS_FREE;
    free_idx_later(s, u, i);
    return -ENOSPC;
}

static void free_rec(struct df_store *s, unsigned u, uint32_t i, int now)
{
    struct cuser *cu = &s->u[u];
    struct rec *rc = &cu->recs[i];
    struct df_user_sh *us = &s->sh->u[u];

    if (rc->type == DF_RT_COMBO) {
        const struct df_combo_spec *c = rc->u.spec;
        for (unsigned k = 0; k < c->ncond; k++)
            if (df_ridx_valid(c->cond[k].atom))
                free_rec(s, u, df_ridx_local(c->cond[k].atom), now);
    }
    if (rc->type != DF_RT_ATOM) {
        /* 暂存替换时 rule_id 可能已经指向另一个版本 */
        if (idmap_get(&cu->map, rc->rule_id) == i)
            idmap_del(&cu->map, rc->rule_id);
        if (rc->flags & REC_COUNTED)
            cu->count[rc->type]--;
    }
    if (rc->type != DF_RT_EXACT && rc->type != DF_RT_ATOM)
        free(rc->u.spec);
    us->meta[i].flags = 0;
    us->meta[i].prio = DF_PRIO_NONE;
    memset(&us->cnt[i], 0, sizeof(us->cnt[i]));
    memset(rc, 0, sizeof(*rc));
    if (now)
        cu->freel[cu->nfree++] = i;
    else
        free_idx_later(s, u, i);
}

/*
 * 新建一条暂存的非精确规则记录（含组合规则的条件原子）。
 * 不登记 rule_id、不计数、不改 staged/dirty，由调用方处理。失败返回 0。
 */
static uint32_t new_staged_rec(struct df_store *s, unsigned u, const struct df_rule_in *r, int act,
                               struct df_err *e)
{
    struct cuser *cu = &s->u[u];
    struct df_user_sh *us = &s->sh->u[u];
    struct rec *rc;
    uint32_t i = alloc_idx(s, u);

    if (i == 0) {
        DF_ERRF(e, "rule table full (commit pending changes to free slots)");
        return 0;
    }
    rc = &cu->recs[i];
    memset(rc, 0, sizeof(*rc));
    rc->u.spec = malloc(spec_size(r->type));
    if (rc->u.spec == NULL) {
        cu->freel[cu->nfree++] = i;
        DF_ERRF(e, "out of memory");
        return 0;
    }
    memcpy(rc->u.spec, &r->u, spec_size(r->type));
    rc->rule_id = r->rule_id;
    rc->prio = r->prio;
    rc->action = (uint16_t)act;
    rc->type = r->type;
    rc->state = DF_RS_ADD;
    us->meta[i].flags = 0;
    us->meta[i].prio = r->prio;
    us->meta[i].rule_id = r->rule_id;
    us->meta[i].action = (uint16_t)act;
    us->meta[i].type = r->type;

    if (r->type == DF_RT_COMBO) {
        struct df_combo_spec *c = rc->u.spec;
        for (unsigned k = 0; k < DF_COMBO_MAX_COND; k++)
            c->cond[k].atom = 0;   /* 原子下标由这里分配，忽略调用方传入的值 */
        for (unsigned k = 0; k < c->ncond; k++) {
            struct df_cond *cd = &c->cond[k];
            uint32_t ai;
            if (cd->type == DF_CT_MASK)
                continue;
            ai = alloc_idx(s, u);
            if (ai == 0) {
                free_rec(s, u, i, 1);   /* 未登记、未计数：只释放已分配的原子和记录 */
                DF_ERRF(e, "rule table full (commit pending changes to free slots)");
                return 0;
            }
            cd->atom = df_ridx(u, ai);
            memset(&cu->recs[ai], 0, sizeof(cu->recs[ai]));
            cu->recs[ai].type = DF_RT_ATOM;
            cu->recs[ai].state = DF_RS_ADD;
            cu->recs[ai].parent = i;
            cu->recs[ai].atom_type = cd->type;
            cu->recs[ai].u.spec = cd;
            us->meta[ai].flags = 0;
            us->meta[ai].prio = DF_PRIO_NONE;
            us->meta[ai].rule_id = r->rule_id;
            us->meta[ai].type = DF_RT_ATOM;
            us->meta[ai].atom_type = cd->type;
        }
    }
    return i;
}

static int check_rule(const struct df_store *s, unsigned u, const struct df_rule_in *r, struct df_err *e)
{
    if (u >= s->cfg.nusers) {
        DF_ERRF(e, "no such user %u", u);
        return -EINVAL;
    }
    if (r->rule_id == ID_EMPTY || r->rule_id == ID_TOMB) {
        DF_ERRF(e, "rule id must be 1..4294967294");
        return -EINVAL;
    }
    if (r->prio > DF_PRIO_MAX) {
        DF_ERRF(e, "priority must be 0..%u", DF_PRIO_MAX);
        return -EINVAL;
    }
    if (r->type != DF_RT_EXACT && spec_size(r->type) == 0) {
        DF_ERRF(e, "bad rule type");
        return -EINVAL;
    }
    if (r->type == DF_RT_COMBO && (r->u.combo.ncond == 0 || r->u.combo.ncond > DF_COMBO_MAX_COND)) {
        DF_ERRF(e, "combo rule needs 1..%d conditions", DF_COMBO_MAX_COND);
        return -EINVAL;
    }
    if (check_action(s, u, &r->act, e) < 0)
        return -EINVAL;
    return 0;
}

int df_store_add(struct df_store *s, unsigned u, const struct df_rule_in *r, struct df_err *e)
{
    struct cuser *cu;
    uint32_t i;
    int act, rc;

    if ((rc = check_rule(s, u, r, e)) < 0)
        return rc;
    cu = &s->u[u];
    if (idmap_get(&cu->map, r->rule_id)) {
        DF_ERRF(e, "rule %u already exists", r->rule_id);
        return -EEXIST;
    }
    act = intern_action(s, u, &r->act, e);
    if (act < 0)
        return -ENOSPC;
    if (r->type == DF_RT_EXACT)
        return add_exact(s, u, r, act, e);
    if (cu->count[r->type] >= type_limit(s, r->type, 0)) {
        DF_ERRF(e, "rule limit %u reached for this type", type_limit(s, r->type, 0));
        return -ENOSPC;
    }
    i = new_staged_rec(s, u, r, act, e);
    if (i == 0)
        return -ENOSPC;
    cu->recs[i].flags |= REC_COUNTED;
    idmap_put(&cu->map, r->rule_id, i);
    cu->count[r->type]++;
    cu->dirty |= dirty_of(&cu->recs[i]);
    cu->staged++;
    return 0;
}

static void set_state_tree(struct cuser *cu, uint32_t i, uint8_t st)
{
    struct rec *rc = &cu->recs[i];

    rc->state = st;
    if (rc->type == DF_RT_COMBO) {
        const struct df_combo_spec *c = rc->u.spec;
        for (unsigned k = 0; k < c->ncond; k++)
            if (df_ridx_valid(c->cond[k].atom))
                cu->recs[df_ridx_local(c->cond[k].atom)].state = st;
    }
}

int df_store_del(struct df_store *s, unsigned u, uint32_t rule_id, struct df_err *e)
{
    struct cuser *cu;
    struct rec *rc;
    uint32_t i;

    if (u >= s->cfg.nusers) {
        DF_ERRF(e, "no such user %u", u);
        return -EINVAL;
    }
    cu = &s->u[u];
    i = idmap_get(&cu->map, rule_id);
    if (i == 0 || cu->recs[i].state == DF_RS_DEL) {
        DF_ERRF(e, "rule %u not found", rule_id);
        return -ENOENT;
    }
    rc = &cu->recs[i];
    if (rc->type == DF_RT_EXACT) {
        struct df_key5 k1, k2;
        exact_keys(&rc->u.x, &k1, &k2);
        df_exact_set(s->sh->exact, &k1, u, 0, NULL);
        if (rc->u.x.bidir)
            df_exact_set(s->sh->exact, &k2, u, 0, NULL);
        if (rc->u.x.family == DF_AF_V4)
            cu->n4--;
        else
            cu->n6--;
        free_rec(s, u, i, 0);
        xgen_bump(s, u);
        return 0;
    }
    if (rc->state == DF_RS_ADD && (rc->flags & REC_REPL_NEW)) {
        /* 删除一条有暂存替换的规则：丢掉新版本，旧版本改为普通的暂存删除 */
        uint32_t old = rc->link;
        free_rec(s, u, i, 1);
        cu->recs[old].flags &= (uint8_t)~REC_REPL_OLD;
        cu->recs[old].link = 0;
        idmap_put(&cu->map, rule_id, old);
        return 0;
    }
    if (rc->state == DF_RS_ADD) {          /* 从未发布过，直接释放 */
        free_rec(s, u, i, 1);
        cu->staged--;
        return 0;
    }
    cu->dirty |= dirty_of(rc);
    set_state_tree(cu, i, DF_RS_DEL);
    cu->staged++;
    return 0;
}

/* ---------------- 原地修改 ---------------- */

static int mask_equal(const struct df_mask_spec *a, const struct df_mask_spec *b)
{
    return a->family == b->family && a->proto == b->proto && a->proto_mask == b->proto_mask &&
           a->wide == b->wide && memcmp(a->sip, b->sip, 16) == 0 &&
           memcmp(a->sip_mask, b->sip_mask, 16) == 0 && memcmp(a->dip, b->dip, 16) == 0 &&
           memcmp(a->dip_mask, b->dip_mask, 16) == 0 && a->sport_lo == b->sport_lo &&
           a->sport_hi == b->sport_hi && a->dport_lo == b->dport_lo && a->dport_hi == b->dport_hi &&
           memcmp(a->smac, b->smac, 6) == 0 && memcmp(a->smac_mask, b->smac_mask, 6) == 0 &&
           memcmp(a->dmac, b->dmac, 6) == 0 && memcmp(a->dmac_mask, b->dmac_mask, 6) == 0 &&
           a->vlan_lo == b->vlan_lo && a->vlan_hi == b->vlan_hi && a->etype == b->etype &&
           a->etype_mask == b->etype_mask && a->plen_lo == b->plen_lo && a->plen_hi == b->plen_hi &&
           a->tcpf == b->tcpf && a->tcpf_mask == b->tcpf_mask && a->bidir == b->bidir;
}

static int kw_equal(const struct df_kw_spec *a, const struct df_kw_spec *b)
{
    return a->base == b->base && a->mode == b->mode && a->len == b->len && a->off_lo == b->off_lo &&
           a->off_hi == b->off_hi && a->len <= DF_KW_MAX_LEN && memcmp(a->value, b->value, a->len) == 0 &&
           memcmp(a->mask, b->mask, a->len) == 0 && a->has_filter == b->has_filter &&
           (!a->has_filter || mask_equal(&a->filter, &b->filter));
}

static int info_equal(const struct df_info_spec *a, const struct df_info_spec *b)
{
    return a->match == b->match && a->len == b->len && a->len <= DF_INFO_MAX_LEN &&
           memcmp(a->pat, b->pat, a->len) == 0;
}

/* 匹配条件是否相同（逐字段比较，不受结构体填充字节影响；组合规则忽略原子下标） */
static int spec_equal(uint8_t type, const void *x, const void *y)
{
    switch (type) {
    case DF_RT_MASK: return mask_equal(x, y);
    case DF_RT_KW: return kw_equal(x, y);
    case DF_RT_HOST: case DF_RT_URL: case DF_RT_SNI: return info_equal(x, y);
    case DF_RT_COMBO: {
        const struct df_combo_spec *a = x, *b = y;
        if (a->ncond != b->ncond)
            return 0;
        for (unsigned k = 0; k < a->ncond; k++) {
            const struct df_cond *p = &a->cond[k], *q = &b->cond[k];
            if (p->type != q->type || p->neg != q->neg || p->clause != q->clause)
                return 0;
            if (p->type == DF_CT_MASK ? !mask_equal(&p->u.m, &q->u.m)
                : p->type == DF_CT_KW ? !kw_equal(&p->u.kw, &q->u.kw)
                : !info_equal(&p->u.info, &q->u.info))
                return 0;
        }
        return 1;
    }
    default: return 0;
    }
}

static int key_in(const struct df_key5 *k, const struct df_key5 *set, unsigned n)
{
    for (unsigned i = 0; i < n; i++)
        if (memcmp(k, &set[i], sizeof(*k)) == 0)
            return 1;
    return 0;
}

static unsigned exact_keyset(const struct df_exact_spec *x, struct df_key5 *k)
{
    exact_keys(x, &k[0], &k[1]);
    return x->bidir && memcmp(&k[0], &k[1], sizeof(k[0])) != 0 ? 2 : 1;
}

/*
 * 精确规则原地替换，立即生效：先登记新五元组，再改动作和优先级，最后删除不再需要的旧五元组。
 * 替换过程中这条规则始终可以命中，没有空窗。
 */
static int replace_exact(struct df_store *s, unsigned u, uint32_t i, const struct df_rule_in *r, int act,
                         struct df_err *e)
{
    struct cuser *cu = &s->u[u];
    struct rec *rc = &cu->recs[i];
    struct df_user_sh *us = &s->sh->u[u];
    const struct df_exact_spec *nx = &r->u.x;
    uint8_t ofam = rc->u.x.family;
    struct df_key5 ok[2], nk[2];
    unsigned non, nnn, added = 0;
    uint32_t ridx = df_ridx(u, i);
    int added_idx[2] = {-1, -1};

    if (nx->family != DF_AF_V4 && nx->family != DF_AF_V6) {
        DF_ERRF(e, "exact rule needs IPv4 or IPv6 addresses");
        return -EINVAL;
    }
    if (nx->family != ofam && (nx->family == DF_AF_V4 ? cu->n4 : cu->n6) >= type_limit(s, DF_RT_EXACT, nx->family)) {
        DF_ERRF(e, "IPv%u exact rule limit %u reached", nx->family, type_limit(s, DF_RT_EXACT, nx->family));
        return -ENOSPC;
    }
    non = exact_keyset(&rc->u.x, ok);
    nnn = exact_keyset(nx, nk);
    for (unsigned k = 0; k < nnn; k++) {
        uint32_t other = df_exact_get(s->sh->exact, &nk[k], u);
        if (other && other != ridx) {
            DF_ERRF(e, "five-tuple already used by rule %u", us->meta[df_ridx_local(other)].rule_id);
            return -EEXIST;
        }
    }
    for (unsigned k = 0; k < nnn; k++) {
        if (key_in(&nk[k], ok, non))
            continue;
        if (df_exact_set(s->sh->exact, &nk[k], u, ridx, e) < 0) {
            for (unsigned q = 0; q < added; q++)
                df_exact_set(s->sh->exact, &nk[added_idx[q]], u, 0, NULL);
            return -ENOSPC;
        }
        added_idx[added++] = (int)k;
    }
    __atomic_store_n(&us->meta[i].action, (uint16_t)act, __ATOMIC_RELEASE);
    __atomic_store_n(&us->meta[i].prio, r->prio, __ATOMIC_RELEASE);
    for (unsigned k = 0; k < non; k++)
        if (!key_in(&ok[k], nk, nnn))
            df_exact_set(s->sh->exact, &ok[k], u, 0, NULL);
    if (nx->family != ofam) {
        if (ofam == DF_AF_V4) {
            cu->n4--;
            cu->n6++;
        } else {
            cu->n6--;
            cu->n4++;
        }
    }
    rc->u.x = *nx;
    rc->prio = r->prio;
    rc->action = (uint16_t)act;
    xgen_bump(s, u);
    return 0;
}

int df_store_replace(struct df_store *s, unsigned u, const struct df_rule_in *r, int *immediate,
                     struct df_err *e)
{
    struct cuser *cu;
    struct rec *rc;
    uint32_t i, j, old;
    int act, ret;

    *immediate = 0;
    if ((ret = check_rule(s, u, r, e)) < 0)
        return ret;
    cu = &s->u[u];
    i = idmap_get(&cu->map, r->rule_id);
    if (i == 0) {
        DF_ERRF(e, "rule %u not found", r->rule_id);
        return -ENOENT;
    }
    rc = &cu->recs[i];
    if (rc->state == DF_RS_DEL) {
        DF_ERRF(e, "rule %u is pending deletion; commit or rollback first", r->rule_id);
        return -EBUSY;
    }
    if (rc->type != r->type) {
        DF_ERRF(e, "rule %u: type cannot be changed (delete it and add a new rule)", r->rule_id);
        return -EINVAL;
    }
    act = intern_action(s, u, &r->act, e);
    if (act < 0)
        return -ENOSPC;
    if (r->type == DF_RT_EXACT) {
        ret = replace_exact(s, u, i, r, act, e);
        *immediate = ret == 0;
        return ret;
    }

    if (rc->state == DF_RS_ADD) {
        /* 还没发布的版本：直接换成新版本，仍然等待提交 */
        old = (rc->flags & REC_REPL_NEW) ? rc->link : 0;
        j = new_staged_rec(s, u, r, act, e);
        if (j == 0)
            return -ENOSPC;
        if (old) {
            cu->recs[j].flags |= REC_REPL_NEW;
            cu->recs[j].link = old;
            cu->recs[old].link = j;
        } else {
            cu->recs[j].flags |= REC_COUNTED;
            cu->count[r->type]++;
        }
        free_rec(s, u, i, 1);
        idmap_put(&cu->map, r->rule_id, j);
        cu->dirty |= dirty_of(&cu->recs[j]);
        return 0;
    }

    if (spec_equal(r->type, rc->u.spec, &r->u)) {
        /* 匹配条件不变：动作立即生效，优先级按优先级调整处理 */
        __atomic_store_n(&s->sh->u[u].meta[i].action, (uint16_t)act, __ATOMIC_RELEASE);
        rc->action = (uint16_t)act;
        *immediate = 1;
        if (r->prio != rc->prio)
            return df_store_prio_batch(s, u, &r->rule_id, &r->prio, 1, e);
        return 0;
    }

    /* 匹配条件变了：新版本暂存，提交时替换旧版本；提交前旧版本继续生效 */
    j = new_staged_rec(s, u, r, act, e);
    if (j == 0)
        return -ENOSPC;
    rc = &cu->recs[i];
    cu->recs[j].flags |= REC_REPL_NEW;
    cu->recs[j].link = i;
    rc->flags |= REC_REPL_OLD;
    rc->link = j;
    cu->dirty |= dirty_of(rc) | dirty_of(&cu->recs[j]);
    set_state_tree(cu, i, DF_RS_DEL);
    idmap_put(&cu->map, r->rule_id, j);
    cu->staged++;
    return 0;
}

int df_store_rollback(struct df_store *s, unsigned u)
{
    struct cuser *cu = &s->u[u];

    for (uint32_t i = 1; i <= cu->max; i++) {
        struct rec *rc = &cu->recs[i];
        if (rc->type == DF_RT_ATOM || rc->state == DF_RS_FREE)
            continue;
        if (rc->state == DF_RS_ADD) {
            free_rec(s, u, i, 1);
        } else if (rc->state == DF_RS_DEL) {
            /* 被替换的旧版本重新登记 rule_id（新版本可能在它之前或之后释放） */
            rc->flags &= (uint8_t)~REC_REPL_OLD;
            rc->link = 0;
            idmap_put(&cu->map, rc->rule_id, i);
            set_state_tree(cu, i, DF_RS_LIVE);
        }
    }
    cu->dirty = 0;
    cu->staged = 0;
    return 0;
}

uint32_t df_store_pending(const struct df_store *s, unsigned u) { return s->u[u].staged; }

/* ---------------- 编译与发布 ---------------- */

/* full：提交用户 u 的暂存修改；否则只按当前已发布的规则集重编译 */
static int visible(const struct rec *r, int self_full)
{
    return r->state == DF_RS_LIVE || (r->state == DF_RS_ADD && self_full) ||
           (r->state == DF_RS_DEL && !self_full);
}

static uint64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000 + (uint64_t)ts.tv_nsec / 1000;
}

static struct df_kw_db *build_kw(struct df_store *s, int only_user, unsigned committing, int full,
                                 unsigned nthreads, uint8_t *users, struct df_err *e)
{
    uint32_t n = 0, cap = 0;
    struct df_kw_pat *p = NULL;
    struct df_kw_db *db;

    for (unsigned u = 0; u < s->cfg.nusers; u++) {
        if (only_user >= 0 && (unsigned)only_user != u)
            continue;
        cap += s->u[u].count[DF_RT_KW] + s->u[u].count[DF_RT_COMBO] * DF_COMBO_MAX_COND;
    }
    p = calloc(cap ? cap : 1, sizeof(*p));
    if (p == NULL) {
        DF_ERRF(e, "out of memory");
        return (struct df_kw_db *)-1;
    }
    if (users)
        *users = 0;
    for (unsigned u = 0; u < s->cfg.nusers; u++) {
        struct cuser *cu = &s->u[u];
        if (only_user >= 0 && (unsigned)only_user != u)
            continue;
        for (uint32_t i = 1; i <= cu->max && n < cap; i++) {
            const struct rec *r = &cu->recs[i];
            const struct df_kw_spec *k;

            if (!visible(r, full && u == committing))
                continue;
            if (r->type == DF_RT_KW)
                k = r->u.spec;
            else if (r->type == DF_RT_ATOM && r->atom_type == DF_CT_KW)
                k = &((const struct df_cond *)r->u.spec)->u.kw;
            else
                continue;
            {
                int sig = 0;
                for (unsigned b = 0; b < k->len; b++)
                    sig |= k->mask[b];
                if (k->len == 0 || k->len > DF_KW_MAX_LEN || !sig) {
                    DF_ERRF(e, "rule %u: keyword mask is all zero or length out of range",
                            r->type == DF_RT_KW ? r->rule_id : cu->recs[r->parent].rule_id);
                    free(p);
                    return (struct df_kw_db *)-1;
                }
            }
            p[n].id = df_ridx(u, i);
            p[n].base = k->base;
            p[n].mode = k->mode;
            p[n].len = k->len;
            p[n].off_lo = k->off_lo;
            p[n].off_hi = k->off_hi;
            p[n].val = k->value;
            p[n].mask = k->mask;
            p[n].opaque = r->type == DF_RT_KW ? k : NULL;
            n++;
            if (users)
                *users |= (uint8_t)(1u << u);
        }
    }
    db = n ? df_kw_build(p, n, nthreads, s->cfg.kw_engine, e) : NULL;
    free(p);
    if (n && db == NULL) {
        /* 引擎报告的是内部下标，换成用户可见的规则号 */
        unsigned rid;
        const char *q = e ? strstr(e->msg, "pattern ") : NULL;
        if (q && sscanf(q, "pattern %u", &rid) == 1) {
            const struct df_rule_meta *mt = &s->sh->u[df_ridx_user(rid)].meta[df_ridx_local(rid)];
            char tmp[200];
            snprintf(tmp, sizeof(tmp), "%.199s", e->msg);
            DF_ERRF(e, "rule %u: %s", mt->rule_id, tmp);
        }
        return (struct df_kw_db *)-1;
    }
    return db;
}

static struct df_info_db *build_info(struct df_store *s, unsigned committing, int full,
                                     uint8_t *users, struct df_err *e)
{
    uint32_t n = 0, cap = 0;
    struct df_info_in *in;
    struct df_info_db *db;

    for (unsigned u = 0; u < s->cfg.nusers; u++)
        cap += s->u[u].count[DF_RT_HOST] + s->u[u].count[DF_RT_URL] + s->u[u].count[DF_RT_SNI] +
               s->u[u].count[DF_RT_COMBO] * DF_COMBO_MAX_COND;
    in = calloc(cap ? cap : 1, sizeof(*in));
    if (in == NULL) {
        DF_ERRF(e, "out of memory");
        return (struct df_info_db *)-1;
    }
    *users = 0;
    for (unsigned u = 0; u < s->cfg.nusers; u++) {
        struct cuser *cu = &s->u[u];
        for (uint32_t i = 1; i <= cu->max && n < cap; i++) {
            const struct rec *r = &cu->recs[i];
            const struct df_info_spec *sp;
            uint8_t kind;

            if (!visible(r, full && u == committing))
                continue;
            if (r->type == DF_RT_HOST || r->type == DF_RT_URL || r->type == DF_RT_SNI) {
                sp = r->u.spec;
                kind = r->type == DF_RT_HOST ? DF_IK_HOST : r->type == DF_RT_SNI ? DF_IK_SNI : DF_IK_URL;
            } else if (r->type == DF_RT_ATOM &&
                       (r->atom_type == DF_CT_HOST || r->atom_type == DF_CT_SNI || r->atom_type == DF_CT_URL)) {
                sp = &((const struct df_cond *)r->u.spec)->u.info;
                kind = r->atom_type == DF_CT_HOST ? DF_IK_HOST : r->atom_type == DF_CT_SNI ? DF_IK_SNI : DF_IK_URL;
            } else {
                continue;
            }
            in[n].ridx = df_ridx(u, i);
            in[n].kind = kind;
            in[n].match = sp->match;
            in[n].len = sp->len;
            in[n].pat = sp->pat;
            n++;
            *users |= (uint8_t)(1u << u);
        }
    }
    db = n ? df_info_build(in, n, s->cfg.nworkers, s->cfg.kw_engine, e) : NULL;
    free(in);
    if (n && db == NULL)
        return (struct df_info_db *)-1;
    return db;
}

static struct df_combo_db *build_combo(struct df_store *s, unsigned committing, int full,
                                       uint8_t *users, struct df_err *e)
{
    uint32_t n = 0, cap = 0;
    struct df_combo_in *in;
    struct df_combo_db *db;

    for (unsigned u = 0; u < s->cfg.nusers; u++)
        cap += s->u[u].count[DF_RT_COMBO];
    in = calloc(cap ? cap : 1, sizeof(*in));
    if (in == NULL) {
        DF_ERRF(e, "out of memory");
        return (struct df_combo_db *)-1;
    }
    *users = 0;
    for (unsigned u = 0; u < s->cfg.nusers; u++) {
        struct cuser *cu = &s->u[u];
        for (uint32_t i = 1; i <= cu->max && n < cap; i++) {
            const struct rec *r = &cu->recs[i];
            if (r->type != DF_RT_COMBO || !visible(r, full && u == committing))
                continue;
            in[n].ridx = df_ridx(u, i);
            in[n].spec = r->u.spec;
            n++;
            *users |= (uint8_t)(1u << u);
        }
    }
    db = n ? df_combo_build(in, n, e) : NULL;
    free(in);
    if (n && db == NULL)
        return (struct df_combo_db *)-1;
    return db;
}

/* 每块规则数：N4/N6 按配置（0 = 自动）；W4/W6/L2 每包查找，块越少越好，按 4 倍切，主要靠编译时间上限拆分 */
static uint32_t chunk_rules(const struct df_store *s, unsigned kind)
{
    uint64_t c = s->cfg.acl_chunk ? s->cfg.acl_chunk : DF_ACL_CHUNK_AUTO;

    if (kind != DF_ACL_N4 && kind != DF_ACL_N6)
        c *= 4;
    return c > UINT32_MAX ? UINT32_MAX : (uint32_t)c;
}

/* 收集用户 u 在 kind 类别里可见的带掩码规则，登记一个新 set 到 b；返回下标，失败返回 -1 */
static int plan_acl(struct df_store *s, struct df_acl_batch *b, unsigned u, unsigned kind, int full,
                    struct df_err *e)
{
    struct cuser *cu = &s->u[u];
    struct df_acl_in *in;
    uint32_t n = 0;
    char name[24];
    int idx;

    in = malloc(sizeof(*in) * (cu->count[DF_RT_MASK] + 1));
    if (in == NULL) {
        DF_ERRF(e, "out of memory");
        return -1;
    }
    for (uint32_t i = 1; i <= cu->max; i++) {
        const struct rec *r = &cu->recs[i];
        if (r->type != DF_RT_MASK || !visible(r, full) || !(df_acl_kinds_of(r->u.spec) & (1u << kind)))
            continue;
        in[n].ridx = df_ridx(u, i);
        in[n].prio = r->prio;
        in[n].s = r->u.spec;
        n++;
    }
    snprintf(name, sizeof(name), "acl%u_%u_%u", u, kind, ++s->seq);
    idx = df_acl_batch_build(b, kind, name, in, n, chunk_rules(s, kind), e);
    free(in);
    return idx;
}

struct keep_ctx {
    const struct cuser *cu;
    unsigned            u;
};

/* 提交之后仍然有效的块成员：已发布、没有暂存删除或替换（LIVE），且是同一条记录的规格 */
static int keep_live(void *ctx, uint32_t ridx, const struct df_mask_spec *sp)
{
    const struct keep_ctx *k = ctx;
    uint32_t i = df_ridx_local(ridx);
    const struct rec *r;

    if (df_ridx_user(ridx) != k->u || i == 0 || i > k->cu->max)
        return 0;
    r = &k->cu->recs[i];
    return r->state == DF_RS_LIVE && r->type == DF_RT_MASK && r->u.spec == sp;
}

/*
 * 提交时的 ACL：在已发布的 set 上增量更新，只重编译有新增/删除成员的块（被删除规则所在的块都会被
 * 替换，旧块过了宽限期才释放，然后才释放被删除规则的规格）。登记的规则数和可见规则数对不上时
 * （不应该发生）整类重建。
 */
static int plan_commit(struct df_store *s, struct df_acl_batch *b, unsigned u, uint32_t what, int *idx,
                       uint32_t *changed, struct df_err *e)
{
    struct cuser *cu = &s->u[u];
    struct df_acl_in *add[DF_ACL_NK] = {0};
    uint32_t nadd[DF_ACL_NK] = {0}, nvis[DF_ACL_NK] = {0};
    struct keep_ctx kc = {cu, u};
    int rc = -ENOMEM;

    for (unsigned k = 0; k < DF_ACL_NK; k++)
        if ((what & (1u << k)) && (add[k] = malloc(sizeof(*add[k]) * (cu->count[DF_RT_MASK] + 1))) == NULL) {
            DF_ERRF(e, "out of memory");
            goto out;
        }
    for (uint32_t i = 1; i <= cu->max; i++) {
        const struct rec *r = &cu->recs[i];
        unsigned kinds;
        if (r->type != DF_RT_MASK || (r->state != DF_RS_LIVE && r->state != DF_RS_ADD))
            continue;
        kinds = df_acl_kinds_of(r->u.spec) & what;
        for (unsigned k = 0; kinds; k++, kinds >>= 1) {
            if (!(kinds & 1))
                continue;
            nvis[k]++;
            if (r->state == DF_RS_ADD) {
                add[k][nadd[k]].ridx = df_ridx(u, i);
                add[k][nadd[k]].prio = r->prio;
                add[k][nadd[k]].s = r->u.spec;
                nadd[k]++;
            }
        }
    }
    for (unsigned k = 0; k < DF_ACL_NK; k++) {
        uint32_t nch = 0;
        char name[24];
        if (!(what & (1u << k)))
            continue;
        snprintf(name, sizeof(name), "acl%u_%u_%u", u, k, ++s->seq);
        idx[k] = df_acl_batch_update(b, k, s->sh->rt->acl[u][k], name, keep_live, &kc, add[k], nadd[k],
                                     s->sh->u[u].meta, chunk_rules(s, k), &nch, e);
        if (idx[k] >= 0 && df_acl_batch_nrules(b, idx[k]) != nvis[k]) {
            df_acl_batch_drop(b, idx[k]);
            idx[k] = plan_acl(s, b, u, k, 1, e);
            nch = 1;
        }
        if (idx[k] < 0) {
            rc = -EINVAL;
            goto out;
        }
        if (nch)
            *changed |= 1u << k;
    }
    rc = 0;
out:
    for (unsigned k = 0; k < DF_ACL_NK; k++)
        free(add[k]);
    return rc;
}

/*
 * 登记用户 u 要更新的 ACL 类别，并行编译后放进 nrt。
 *   full：提交，what 里的类别在已发布的 set 上增量更新（只重编译成员有增删的块）；
 *   否则：优先级调整，只重编译成员优先级与 meta 不一致的块。
 * 没变的块与旧 set 共享。*changed 为实际替换的类别位图。失败时 nrt 不变。
 */
static int build_acls(struct df_store *s, unsigned u, int full, uint32_t what, struct df_rt *nrt,
                      uint32_t *changed, struct df_err *e)
{
    const struct df_rt *old = s->sh->rt;
    struct df_acl_set *sets[DF_ACL_NK] = {0};
    struct df_acl_batch *b;
    int idx[DF_ACL_NK];
    int rc = -EINVAL;

    *changed = 0;
    if (!(what & D_ACL_ALL))
        return 0;
    b = df_acl_batch_new(s->cfg.acl_max_size, s->cfg.socket, e);
    if (b == NULL)
        return -ENOMEM;
    for (unsigned k = 0; k < DF_ACL_NK; k++)
        idx[k] = -1;
    if (full && plan_commit(s, b, u, what & D_ACL_ALL, idx, changed, e) < 0)
        goto out;
    for (unsigned k = 0; k < DF_ACL_NK && !full; k++) {
        if (!(what & (1u << k)))
            continue;
        if (old->acl[u][k]) {
            uint32_t nstale;
            char name[24];
            snprintf(name, sizeof(name), "acl%u_%u_%u", u, k, ++s->seq);
            idx[k] = df_acl_batch_reprio(b, old->acl[u][k], name, s->sh->u[u].meta, &nstale, e);
            if (idx[k] >= 0 && nstale == 0)
                continue;                  /* 这个类别没有块受影响 */
        } else {
            continue;                      /* 没有已发布的规则 */
        }
        if (idx[k] < 0)
            goto out;
        *changed |= 1u << k;
    }
    if (*changed == 0) {
        rc = 0;
        goto out;
    }
    if ((rc = df_acl_batch_run(b, e)) < 0)
        goto out;
    for (unsigned k = 0; k < DF_ACL_NK; k++)
        if ((*changed & (1u << k)) && df_acl_batch_take(b, idx[k], &sets[k]) < 0) {
            DF_ERRF(e, "out of memory");
            rc = -ENOMEM;
            goto out;
        }
    for (unsigned k = 0; k < DF_ACL_NK; k++) {
        if (!(*changed & (1u << k)))
            continue;
        nrt->acl[u][k] = sets[k];
        sets[k] = NULL;
        if (nrt->acl[u][k])
            nrt->acl_mask[u] |= (uint8_t)(1u << k);
        else
            nrt->acl_mask[u] &= (uint8_t)~(1u << k);
    }
    rc = 0;
out:
    for (unsigned k = 0; k < DF_ACL_NK; k++)
        df_acl_free(sets[k]);
    df_acl_batch_free(b);
    if (rc < 0)
        *changed = 0;
    return rc;
}

#define BAD(p) ((void *)(p) == (void *)-1)

static int rebuild(struct df_store *s, unsigned u, int full, uint32_t what, struct df_err *e)
{
    struct df_shared *sh = s->sh;
    struct df_rt *old = sh->rt, *nrt = malloc(sizeof(*nrt));
    struct cuser *cu = &s->u[u];
    uint64_t t0 = now_us();
    uint32_t acl_changed = 0;
    int fail = 0;

    if (nrt == NULL) {
        DF_ERRF(e, "out of memory");
        return -ENOMEM;
    }
    *nrt = *old;
    if (build_acls(s, u, full, what, nrt, &acl_changed, e) < 0) {
        fail = 1;
        goto out;
    }
    if (!full && acl_changed == 0 && !(what & ~D_ACL_ALL)) {
        /* 优先级调整没有影响任何块（例如改成原来的值）：不用发布 */
        free(nrt);
        return 0;
    }
    if (what & D_KW) {
        /*
         * 所有用户的关键字合并成一个库（每个报文只扫描一遍）。其他用户的模式都是之前编译通过的，
         * 编译失败时 build_kw 会报出出错的规则号；失败时旧库继续生效，其他用户不受影响。
         */
        nrt->kw = build_kw(s, -1, u, full, s->cfg.nworkers, &nrt->kw_users, e);
        if (BAD(nrt->kw)) {
            nrt->kw = old->kw;
            fail = 1;
            goto out;
        }
    }
    if (what & D_INFO) {
        nrt->info = build_info(s, u, full, &nrt->info_users, e);
        if (BAD(nrt->info)) {
            nrt->info = old->info;
            fail = 1;
            goto out;
        }
    }
    if (what & D_COMBO) {
        nrt->combo = build_combo(s, u, full, &nrt->combo_users, e);
        if (BAD(nrt->combo)) {
            nrt->combo = old->combo;
            fail = 1;
            goto out;
        }
    }
out:
    if (fail) {
        /* 释放本次新编译的部分，旧规则库保持不变 */
        for (unsigned k = 0; k < DF_ACL_NK; k++)
            if (nrt->acl[u][k] != old->acl[u][k])
                df_acl_free(nrt->acl[u][k]);
        if (nrt->kw != old->kw)
            df_kw_free(nrt->kw);
        if (nrt->info != old->info)
            df_info_free(nrt->info);
        if (nrt->combo != old->combo)
            df_combo_free(nrt->combo);
        free(nrt);
        return -EINVAL;
    }

    if (full) {
        for (uint32_t i = 1; i <= cu->max; i++) {
            struct rec *r = &cu->recs[i];
            struct df_rule_meta *mt = &sh->u[u].meta[i];
            if (r->state == DF_RS_ADD) {
                mt->prio = r->type == DF_RT_ATOM ? DF_PRIO_NONE : r->prio;
                __atomic_store_n(&mt->flags, DF_RMF_ACTIVE, __ATOMIC_RELEASE);
            } else if (r->state == DF_RS_DEL) {
                __atomic_store_n(&mt->flags, 0, __ATOMIC_RELEASE);
                mt->prio = DF_PRIO_NONE;
            }
        }
    }
    __atomic_store_n(&sh->rt, nrt, __ATOMIC_RELEASE);
    /*
     * 流上缓存的只有 ACL 结果（其他引擎的结果每包按当前元数据比较），ACL 变了要递增 gen。
     * worker 每批先取 rt（df_worker_process 开头）、后取 gen（static_stage）：先等一个宽限期，
     * 所有 worker 都换到新 rt 之后再递增 gen，否则 worker 可能把旧 rt 查到的结果配上新 gen 缓存，
     * 这条流以后一直用旧结果。递增后再等一个宽限期：返回时已经没有 worker 在用旧 gen 下缓存的结果
     * （下面释放的规则下标也不会再被引用）。
     */
    rcu_sync(s);
    if (acl_changed) {
        gen_bump(s, u);
        rcu_sync(s);
    }

    /* 旧 set 里没被新 set 共享的块在这里释放（引用计数归零） */
    for (unsigned k = 0; k < DF_ACL_NK; k++)
        if (nrt->acl[u][k] != old->acl[u][k])
            df_acl_free(old->acl[u][k]);
    if (nrt->kw != old->kw)
        df_kw_free(old->kw);
    if (nrt->info != old->info)
        df_info_free(old->info);
    if (nrt->combo != old->combo)
        df_combo_free(old->combo);
    free(old);

    if (full) {
        for (uint32_t i = 1; i <= cu->max; i++) {
            struct rec *r = &cu->recs[i];
            if (r->type == DF_RT_ATOM)
                continue;
            if (r->state == DF_RS_ADD) {
                r->flags &= (uint8_t)~REC_REPL_NEW;
                r->link = 0;
                set_state_tree(cu, i, DF_RS_LIVE);
            } else if (r->state == DF_RS_DEL) {
                if (r->flags & REC_REPL_OLD) {
                    /* 替换完成：计数和命中统计转给新版本 */
                    uint32_t j = r->link;
                    struct df_rule_cnt *from = &sh->u[u].cnt[i], *to = &sh->u[u].cnt[j];
                    __atomic_fetch_add(&to->pkts, from->pkts, __ATOMIC_RELAXED);
                    __atomic_fetch_add(&to->bytes, from->bytes, __ATOMIC_RELAXED);
                    if (from->last_ts > to->last_ts)
                        __atomic_store_n(&to->last_ts, from->last_ts, __ATOMIC_RELAXED);
                    r->flags &= (uint8_t)~REC_COUNTED;
                    cu->recs[j].flags |= REC_COUNTED;
                }
                free_rec(s, u, i, 1);
            }
        }
        cu->staged = 0;
    }
    while (cu->npend)
        cu->freel[cu->nfree++] = cu->pend[--cu->npend];
    /* 只有提交才消化暂存修改；优先级重编译（full == 0）不能清掉暂存修改留下的重编译标记 */
    if (full)
        cu->dirty &= ~what;
    s->commits++;
    s->last_build_us = now_us() - t0;
    return 0;
}

int df_store_commit(struct df_store *s, unsigned u, struct df_err *e)
{
    struct cuser *cu;

    if (u >= s->cfg.nusers) {
        DF_ERRF(e, "no such user %u", u);
        return -EINVAL;
    }
    cu = &s->u[u];
    if (cu->dirty == 0 && cu->staged == 0) {
        if (cu->npend) {
            rcu_sync(s);
            while (cu->npend)
                cu->freel[cu->nfree++] = cu->pend[--cu->npend];
        }
        return 0;
    }
    return rebuild(s, u, 1, cu->dirty, e);
}

static int set_prio(struct df_store *s, unsigned u, uint32_t rule_id, uint32_t prio,
                    uint32_t *acl_kinds, struct df_err *e)
{
    struct cuser *cu = &s->u[u];
    struct rec *rc;
    uint32_t i = idmap_get(&cu->map, rule_id);

    if (i == 0) {
        DF_ERRF(e, "rule %u not found", rule_id);
        return -ENOENT;
    }
    if (prio > DF_PRIO_MAX) {
        DF_ERRF(e, "priority must be 0..%u", DF_PRIO_MAX);
        return -EINVAL;
    }
    rc = &cu->recs[i];
    rc->prio = prio;
    __atomic_store_n(&s->sh->u[u].meta[i].prio, prio, __ATOMIC_RELEASE);
    if (rc->type == DF_RT_MASK && rc->state != DF_RS_ADD)
        *acl_kinds |= df_acl_kinds_of(rc->u.spec);
    if (rc->flags & REC_REPL_NEW) {
        /* 有暂存替换：正在生效的旧版本也立即改用新优先级 */
        struct rec *old = &cu->recs[rc->link];
        old->prio = prio;
        __atomic_store_n(&s->sh->u[u].meta[rc->link].prio, prio, __ATOMIC_RELEASE);
        if (old->type == DF_RT_MASK)
            *acl_kinds |= df_acl_kinds_of(old->u.spec);
    }
    return 0;
}

int df_store_prio_batch(struct df_store *s, unsigned u, const uint32_t *ids, const uint32_t *prios,
                        unsigned n, struct df_err *e)
{
    uint32_t kinds = 0;
    int rc = 0;

    if (u >= s->cfg.nusers) {
        DF_ERRF(e, "no such user %u", u);
        return -EINVAL;
    }
    /* 先全部校验，保证一批修改要么全部生效要么全部不生效 */
    for (unsigned i = 0; i < n; i++) {
        if (prios[i] > DF_PRIO_MAX) {
            DF_ERRF(e, "rule %u: priority must be 0..%u", ids[i], DF_PRIO_MAX);
            return -EINVAL;
        }
        if (idmap_get(&s->u[u].map, ids[i]) == 0) {
            DF_ERRF(e, "rule %u not found", ids[i]);
            return -ENOENT;
        }
    }
    /* 精确、关键字、HOST/URL/SNI、组合规则的结果每包按元数据里的当前优先级比较，改完立即生效 */
    for (unsigned i = 0; i < n && rc == 0; i++)
        rc = set_prio(s, u, ids[i], prios[i], &kinds, e);
    /*
     * ACL 内部按编译时的优先级选结果：重编译成员优先级变了的块（只针对已发布的规则，各块并行），
     * 一次发布，之后 ACL 结果缓存失效。失败时优先级仍然生效（调用方据此记日志），这些类别标记为
     * 需要重编译：下次提交时增量更新会发现成员优先级与元数据不一致的块并重编译；在那之前的
     * 任何一次优先级调整也会顺带重编译它们。
     */
    if (kinds) {
        int r2 = rebuild(s, u, 0, kinds, e);
        if (r2 < 0)
            s->u[u].dirty |= kinds;
        if (rc == 0)
            rc = r2;
    }
    return rc;
}

int df_store_prio(struct df_store *s, unsigned u, uint32_t rule_id, uint32_t prio, struct df_err *e)
{
    return df_store_prio_batch(s, u, &rule_id, &prio, 1, e);
}

int df_store_set_default(struct df_store *s, unsigned u, const struct df_action *a, struct df_err *e)
{
    int act;

    if (u >= s->cfg.nusers || check_action(s, u, a, e) < 0)
        return -EINVAL;
    act = intern_action(s, u, a, e);
    if (act < 0)
        return -ENOSPC;
    __atomic_store_n(&s->sh->u[u].default_act, (uint16_t)act, __ATOMIC_RELEASE);
    return 0;
}

int df_store_set_enabled(struct df_store *s, unsigned u, int on)
{
    if (u >= s->cfg.nusers)
        return -EINVAL;
    __atomic_store_n(&s->sh->u[u].enabled, (uint8_t)(on != 0), __ATOMIC_RELEASE);
    return 0;
}

int df_store_add_encap(struct df_store *s, unsigned u, const char *name, const struct df_encap *en,
                       struct df_err *e)
{
    struct cuser *cu = &s->u[u];

    if (u >= s->cfg.nusers || name == NULL || name[0] == '\0' || strlen(name) >= 32) {
        DF_ERRF(e, "bad encap name");
        return -EINVAL;
    }
    if (df_store_encap_id(s, u, name) > 0) {
        DF_ERRF(e, "encap '%s' already exists (templates are immutable)", name);
        return -EEXIST;
    }
    if (en->len == 0 || en->len > DF_ENCAP_MAX_LEN || en->nfields > DF_ENCAP_MAX_FIELDS) {
        DF_ERRF(e, "encap must be 1..%d bytes with at most %d fields", DF_ENCAP_MAX_LEN,
                DF_ENCAP_MAX_FIELDS);
        return -EINVAL;
    }
    for (unsigned id = 1; id <= DF_MAX_ENCAPS; id++)
        if (cu->encap_name[id][0] == '\0') {
            s->sh->u[u].encap[id] = *en;
            __atomic_thread_fence(__ATOMIC_RELEASE);
            snprintf(cu->encap_name[id], sizeof(cu->encap_name[id]), "%s", name);
            return (int)id;
        }
    DF_ERRF(e, "too many encap templates (max %d)", DF_MAX_ENCAPS);
    return -ENOSPC;
}

int df_store_encap_id(const struct df_store *s, unsigned u, const char *name)
{
    if (u >= s->cfg.nusers)
        return -1;
    for (unsigned id = 1; id <= DF_MAX_ENCAPS; id++)
        if (strcmp(s->u[u].encap_name[id], name) == 0)
            return (int)id;
    return -1;
}

const char *df_store_encap_name(const struct df_store *s, unsigned u, unsigned id)
{
    if (u >= s->cfg.nusers || id == 0 || id > DF_MAX_ENCAPS || s->u[u].encap_name[id][0] == '\0')
        return NULL;
    return s->u[u].encap_name[id];
}

/* ---------------- 查询 ---------------- */

static void rec_out(const struct df_store *s, unsigned u, const struct rec *rc, struct df_rule_in *out)
{
    memset(out, 0, sizeof(*out));
    out->rule_id = rc->rule_id;
    out->prio = rc->prio;
    out->type = rc->type;
    out->act = s->sh->u[u].act[rc->action];
    if (rc->type == DF_RT_EXACT)
        out->u.x = rc->u.x;
    else
        memcpy(&out->u, rc->u.spec, spec_size(rc->type));
}

int df_store_get(const struct df_store *s, unsigned u, uint32_t rule_id, struct df_rule_in *out,
                 uint8_t *state)
{
    uint32_t i;

    if (u >= s->cfg.nusers)
        return -EINVAL;
    i = idmap_get(&s->u[u].map, rule_id);
    if (i == 0)
        return -ENOENT;
    if (out)
        rec_out(s, u, &s->u[u].recs[i], out);
    if (state)
        *state = (s->u[u].recs[i].flags & REC_REPL_NEW) ? DF_RS_UPD : s->u[u].recs[i].state;
    return 0;
}

static int next_view(const struct df_store *s, unsigned u, uint32_t *cursor, uint8_t type, int published,
                     struct df_rule_in *out, uint8_t *state)
{
    const struct cuser *cu;

    if (u >= s->cfg.nusers)
        return 0;
    cu = &s->u[u];
    for (uint32_t i = *cursor + 1; i <= cu->max; i++) {
        const struct rec *rc = &cu->recs[i];
        if (rc->state == DF_RS_FREE || rc->type == DF_RT_ATOM || (type && rc->type != type))
            continue;
        if (published ? rc->state == DF_RS_ADD : (rc->flags & REC_REPL_OLD) != 0)
            continue;
        *cursor = i;
        if (out)
            rec_out(s, u, rc, out);
        if (state)
            *state = (rc->flags & REC_REPL_NEW) ? DF_RS_UPD : rc->state;
        return 1;
    }
    *cursor = cu->max;
    return 0;
}

int df_store_next(const struct df_store *s, unsigned u, uint32_t *cursor, uint8_t type,
                  struct df_rule_in *out, uint8_t *state)
{
    return next_view(s, u, cursor, type, 0, out, state);
}

int df_store_next_published(const struct df_store *s, unsigned u, uint32_t *cursor, uint8_t type,
                            struct df_rule_in *out, uint8_t *state)
{
    return next_view(s, u, cursor, type, 1, out, state);
}

uint32_t df_store_count(const struct df_store *s, unsigned u, uint8_t type)
{
    return u < s->cfg.nusers && type < DF_RT_NTYPES ? s->u[u].count[type] : 0;
}

uint32_t df_store_ridx(const struct df_store *s, unsigned u, uint32_t rule_id)
{
    uint32_t i;
    if (u >= s->cfg.nusers)
        return 0;
    i = idmap_get(&s->u[u].map, rule_id);
    return i ? df_ridx(u, i) : 0;
}

uint32_t df_store_slots_free(const struct df_store *s, unsigned u)
{
    return u < s->cfg.nusers ? s->u[u].nfree + s->u[u].npend : 0;
}

uint32_t df_store_slots_total(const struct df_store *s, unsigned u)
{
    return u < s->cfg.nusers ? s->u[u].max : 0;
}

uint64_t df_store_commits(const struct df_store *s) { return s->commits; }
uint64_t df_store_last_build_us(const struct df_store *s) { return s->last_build_us; }
