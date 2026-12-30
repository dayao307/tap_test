/* SPDX-License-Identifier: BSD-3-Clause */
#include <stdlib.h>
#include <string.h>

#include "rule/df_info.h"
#include "rule/df_kw.h"
#include "rule/df_rule.h"

struct ient {
    uint64_t h;
    uint32_t name_off;
    uint16_t name_len;
    uint8_t  kind;
    uint8_t  wild;
    uint32_t refs_off;
    uint32_t nrefs;
};

struct df_info_db {
    struct ient     *tab;
    uint32_t         mask;
    char            *names;
    uint32_t        *refs;
    struct df_kw_db *url_kw;     /* URL 前缀/子串 */
    uint32_t         count[DF_IK_N];
};

static uint64_t ihash(unsigned kind, int wild, const char *s, uint16_t n)
{
    return df_hash64(s, n, ((uint64_t)kind << 8) | (uint64_t)wild) | 1;   /* 0 表示空槽 */
}

static const struct ient *ifind(const struct df_info_db *db, unsigned kind, int wild,
                                const char *s, uint16_t n)
{
    uint64_t h = ihash(kind, wild, s, n);

    if (db->tab == NULL)
        return NULL;
    for (uint32_t i = (uint32_t)h & db->mask;; i = (i + 1) & db->mask) {
        const struct ient *e = &db->tab[i];
        if (e->h == 0)
            return NULL;
        if (e->h == h && e->kind == kind && e->wild == wild && e->name_len == n &&
            memcmp(db->names + e->name_off, s, n) == 0)
            return e;
    }
}

struct sort_item {
    uint64_t h;
    uint32_t idx;
};

static int cmp_item(const void *a, const void *b, void *ctx)
{
    const struct sort_item *x = a, *y = b;
    const struct df_info_in *in = ctx;
    const struct df_info_in *p = &in[x->idx], *q = &in[y->idx];

    if (x->h != y->h)
        return x->h < y->h ? -1 : 1;
    if (p->kind != q->kind)
        return p->kind - q->kind;
    if (p->match != q->match)
        return p->match - q->match;
    if (p->len != q->len)
        return p->len - q->len;
    return memcmp(p->pat, q->pat, p->len);
}

static const struct df_info_in *g_sort_in;
static int cmp_item_g(const void *a, const void *b) { return cmp_item(a, b, (void *)g_sort_in); }

struct df_info_db *df_info_build(const struct df_info_in *in, uint32_t n, unsigned nthreads,
                                 int kw_engine, struct df_err *e)
{
    struct df_info_db *db = calloc(1, sizeof(*db));
    struct sort_item *it = NULL;
    struct df_kw_pat *kp = NULL;
    uint32_t nkey = 0, nkw = 0, cap = 16, nref = 0;
    size_t name_bytes = 0, name_pos = 0;

    if (db == NULL)
        goto oom;
    it = malloc(sizeof(*it) * (n ? n : 1));
    kp = malloc(sizeof(*kp) * (n ? n : 1));
    if (it == NULL || kp == NULL)
        goto oom;

    for (uint32_t i = 0; i < n; i++) {
        const struct df_info_in *r = &in[i];

        if (r->kind >= DF_IK_N || r->len == 0) {
            DF_ERRF(e, "info rule %u: empty pattern", r->ridx);
            goto fail;
        }
        db->count[r->kind]++;
        if (r->kind == DF_IK_URL && (r->match == DF_IM_PREFIX || r->match == DF_IM_SUBSTR)) {
            struct df_kw_pat *p = &kp[nkw++];
            memset(p, 0, sizeof(*p));
            p->id = r->ridx;
            p->base = 0;
            p->mode = r->match == DF_IM_PREFIX ? DF_KM_FIXED : DF_KM_ANY;
            p->len = r->len > DF_KW_MAX_LEN ? DF_KW_MAX_LEN : r->len;
            p->val = (const uint8_t *)r->pat;
            p->mask = NULL;   /* 下面统一填全 0xff 掩码 */
            continue;
        }
        it[nkey].h = ihash(r->kind, r->match == DF_IM_SUFFIX, r->pat, r->len);
        it[nkey].idx = i;
        nkey++;
        name_bytes += r->len;
    }

    /* URL 前缀/子串交给关键字引擎；长度超过 DF_KW_MAX_LEN 的截断为前 128 字节 */
    if (nkw) {
        static uint8_t ff[DF_KW_MAX_LEN];
        memset(ff, 0xff, sizeof(ff));
        for (uint32_t i = 0; i < nkw; i++)
            kp[i].mask = ff;
        db->url_kw = df_kw_build(kp, nkw, nthreads, kw_engine, e);
        if (db->url_kw == NULL)
            goto fail;
    }

    /* 相同 key 的规则合并为一个表项，ridx 列表放在 refs 中 */
    g_sort_in = in;
    qsort(it, nkey, sizeof(*it), cmp_item_g);
    while (cap < nkey * 2)
        cap <<= 1;
    db->mask = cap - 1;
    db->tab = calloc(cap, sizeof(*db->tab));
    db->names = malloc(name_bytes ? name_bytes : 1);
    db->refs = malloc(sizeof(uint32_t) * (nkey ? nkey : 1));
    if (db->tab == NULL || db->names == NULL || db->refs == NULL)
        goto oom;
    for (uint32_t a = 0; a < nkey;) {
        const struct df_info_in *r = &in[it[a].idx];
        uint32_t b = a + 1, slot;
        struct ient *t;

        while (b < nkey && cmp_item(&it[a], &it[b], (void *)in) == 0)
            b++;
        for (slot = (uint32_t)it[a].h & db->mask; db->tab[slot].h != 0; slot = (slot + 1) & db->mask)
            ;
        t = &db->tab[slot];
        t->h = it[a].h;
        t->kind = r->kind;
        t->wild = r->match == DF_IM_SUFFIX;
        t->name_off = (uint32_t)name_pos;
        t->name_len = r->len;
        memcpy(db->names + name_pos, r->pat, r->len);
        name_pos += r->len;
        t->refs_off = nref;
        t->nrefs = b - a;
        for (uint32_t k = a; k < b; k++)
            db->refs[nref++] = in[it[k].idx].ridx;
        a = b;
    }
    free(it);
    free(kp);
    return db;
oom:
    DF_ERRF(e, "out of memory");
fail:
    free(it);
    free(kp);
    df_info_free(db);
    return NULL;
}

void df_info_free(struct df_info_db *db)
{
    if (db == NULL)
        return;
    df_kw_free(db->url_kw);
    free(db->tab);
    free(db->names);
    free(db->refs);
    free(db);
}

uint32_t df_info_count(const struct df_info_db *db, unsigned kind)
{
    return db && kind < DF_IK_N ? db->count[kind] : 0;
}

static void report(const struct df_info_db *db, const struct ient *e, df_info_fn fn, void *ctx)
{
    for (uint32_t i = 0; i < e->nrefs; i++)
        fn(db->refs[e->refs_off + i], ctx);
}

void df_info_match_name(const struct df_info_db *db, unsigned kind, const char *name, uint16_t len,
                        df_info_fn fn, void *ctx)
{
    const struct ient *e;
    int levels = 0;

    if (db == NULL || len == 0)
        return;
    e = ifind(db, kind, 0, name, len);
    if (e)
        report(db, e, fn, ctx);
    /* 后缀通配：a.b.c 依次查 b.c、c */
    for (uint16_t i = 0; i < len && levels < 16; i++) {
        if (name[i] != '.' || i + 1 >= len)
            continue;
        levels++;
        e = ifind(db, kind, 1, name + i + 1, (uint16_t)(len - i - 1));
        if (e)
            report(db, e, fn, ctx);
    }
}

struct url_ctx {
    df_info_fn fn;
    void *ctx;
};

static int url_hit(uint32_t id, const void *opaque, void *c)
{
    (void)opaque;
    struct url_ctx *u = c;
    u->fn(id, u->ctx);
    return 0;
}

void df_info_match_url(const struct df_info_db *db, unsigned thread, const char *url, uint16_t len,
                       df_info_fn fn, void *ctx)
{
    const struct ient *e;

    if (db == NULL || len == 0)
        return;
    e = ifind(db, DF_IK_URL, 0, url, len);
    if (e)
        report(db, e, fn, ctx);
    if (db->url_kw) {
        struct url_ctx u = {fn, ctx};
        df_kw_scan(db->url_kw, thread, 0, (const uint8_t *)url, len, url_hit, &u);
    }
}
