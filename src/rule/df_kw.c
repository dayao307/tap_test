/* SPDX-License-Identifier: BSD-3-Clause */
#include <stdlib.h>
#include <string.h>

#include "rule/df_kw.h"
#include "rule/df_rule.h"

#ifdef DF_HAVE_HYPERSCAN
#include <hs/hs.h>
#endif

#define NONE32 0xffffffffu

/* ---------------- 内置匹配器：锚点过滤 + 验证 ----------------
 *
 * 每个模式选一段连续的全掩码字节（最长 4 字节）作锚点，优先选全体模式里出现次数最少的
 * 4 字节（避免 "www." 这类公共前缀让一个锚点挂上千条模式）。
 * 扫描时每个位置读 4 字节，先查 2^20 位过滤器（128KB，命中 L2），通过后再查 hash 链并逐字节验证。
 */

#define FILT_BITS 20
#define FILT_WORDS (1u << (FILT_BITS - 6))


struct ref_ent {
    uint32_t key;
    uint32_t next;
    uint32_t pat;
    uint16_t aoff;
};

struct ref_tbl {
    uint32_t        shift;     /* 桶号 = hash >> shift */
    uint32_t       *head;
    struct ref_ent *ent;
    uint32_t        n;
    uint64_t       *filter;    /* FILT_WORDS 个 64 位字 */
};

struct ref_buf {
    struct ref_tbl tbl[4];     /* 锚点长度 1..4 */
    uint8_t        has;        /* 位图：存在哪些锚点长度 */
    uint32_t      *unanch;     /* 没有完整字节可作锚点的模式 */
    uint32_t       nunanch;
};

struct df_kw_db {
    int               engine;
    uint32_t          npat;
    struct df_kw_pat *pats;
    uint8_t          *store;
    uint8_t           bufs;
    uint32_t          limit[DF_KW_NBUF];
    unsigned          nthreads;
    struct ref_buf    ref[DF_KW_NBUF];
#ifdef DF_HAVE_HYPERSCAN
    hs_database_t    *hs[DF_KW_NBUF];     /* 带部分掩码的模式：正则 + 偏移扩展参数 */
    hs_database_t    *lit[DF_KW_NBUF];    /* 全掩码模式：字面量接口，编译快；偏移在回调里检查 */
    hs_scratch_t    **scratch;
#endif
};

static const uint32_t key_mask[5] = {0, 0xffu, 0xffffu, 0xffffffu, 0xffffffffu};

/* 小端读取 l 字节（l 为 1..4） */
static inline uint32_t load_key(const uint8_t *p, unsigned l)
{
    uint32_t k = 0;
    switch (l) {
    case 4: memcpy(&k, p, 4); break;
    case 3: k = (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16; break;
    case 2: k = (uint32_t)p[0] | (uint32_t)p[1] << 8; break;
    default: k = p[0]; break;
    }
    return k;
}

static inline uint32_t key_hash(uint32_t k) { return k * 0x9E3779B1u; }
static inline uint32_t key_filt(uint32_t k) { return (k * 0x85EBCA6Bu) >> (32 - FILT_BITS); }


int df_kw_hs_available(void)
{
#ifdef DF_HAVE_HYPERSCAN
    return 1;
#else
    return 0;
#endif
}

const char *df_kw_engine_name(const struct df_kw_db *db)
{
    return db && db->engine == DF_KWE_HYPERSCAN ? "hyperscan" : "builtin";
}

uint8_t df_kw_bufs(const struct df_kw_db *db) { return db ? db->bufs : 0; }
uint32_t df_kw_count(const struct df_kw_db *db) { return db ? db->npat : 0; }
uint32_t df_kw_limit(const struct df_kw_db *db, unsigned buf)
{
    return db && buf < DF_KW_NBUF ? db->limit[buf] : 0;
}

static int pat_check(const struct df_kw_pat *p, struct df_err *e)
{
    int sig = 0;

    if (p->len == 0 || p->len > DF_KW_MAX_LEN) {
        DF_ERRF(e, "pattern %u: length %u out of range 1..%u", p->id, p->len, DF_KW_MAX_LEN);
        return -1;
    }
    if (p->base >= DF_KW_NBUF || p->mode > DF_KM_ANY) {
        DF_ERRF(e, "pattern %u: bad base or offset mode", p->id);
        return -1;
    }
    if (p->mode == DF_KM_WINDOW && p->off_hi < p->off_lo) {
        DF_ERRF(e, "pattern %u: window end before start", p->id);
        return -1;
    }
    for (unsigned i = 0; i < p->len; i++)
        sig |= p->mask[i];
    if (!sig) {
        DF_ERRF(e, "pattern %u: mask is all zero", p->id);
        return -1;
    }
    return 0;
}

static int verify(const struct df_kw_pat *p, const uint8_t *d, uint32_t len, int64_t start)
{
    if (start < 0 || (uint64_t)start + p->len > len)
        return 0;
    if (p->mode == DF_KM_FIXED && start != p->off_lo)
        return 0;
    if (p->mode == DF_KM_WINDOW && (start < p->off_lo || start > p->off_hi))
        return 0;
    for (unsigned i = 0; i < p->len; i++)
        if ((d[start + i] & p->mask[i]) != (p->val[i] & p->mask[i]))
            return 0;
    return 1;
}

static void ref_free(struct ref_buf *rb)
{
    for (int l = 0; l < 4; l++) {
        free(rb->tbl[l].head);
        free(rb->tbl[l].ent);
        free(rb->tbl[l].filter);
    }
    free(rb->unanch);
}

/* 统计 4 字节候选锚点在全体模式里出现的次数（开放寻址计数表） */
struct cnt_tab {
    uint32_t *key;
    uint32_t *cnt;
    uint8_t  *used;
    uint32_t  mask;
};

static uint32_t *cnt_slot(struct cnt_tab *c, uint32_t k)
{
    for (uint32_t i = key_hash(k) & c->mask;; i = (i + 1) & c->mask) {
        if (!c->used[i]) {
            c->used[i] = 1;
            c->key[i] = k;
            c->cnt[i] = 0;
            return &c->cnt[i];
        }
        if (c->key[i] == k)
            return &c->cnt[i];
    }
}

static int ref_build(struct df_kw_db *db, unsigned buf)
{
    struct ref_buf *rb = &db->ref[buf];
    uint32_t cnt[4] = {0}, nwin = 0, cap = 16;
    uint32_t *alen = malloc(sizeof(uint32_t) * (db->npat + 1));
    uint16_t *aoff = malloc(sizeof(uint16_t) * (db->npat + 1));
    struct cnt_tab ct = {0};
    int rc = -1;

    memset(rb, 0, sizeof(*rb));
    if (alen == NULL || aoff == NULL)
        goto out;
    /* 第一遍：统计所有 4 字节候选窗口 */
    for (uint32_t i = 0; i < db->npat; i++)
        if (db->pats[i].base == buf)
            nwin += db->pats[i].len;
    while (cap < nwin * 2 + 16)
        cap <<= 1;
    ct.key = malloc(sizeof(uint32_t) * cap);
    ct.cnt = malloc(sizeof(uint32_t) * cap);
    ct.used = calloc(cap, 1);
    ct.mask = cap - 1;
    if (!ct.key || !ct.cnt || !ct.used)
        goto out;
    for (uint32_t i = 0; i < db->npat; i++) {
        const struct df_kw_pat *p = &db->pats[i];
        if (p->base != buf)
            continue;
        for (unsigned j = 0; j + 4 <= p->len; j++)
            if ((p->mask[j] & p->mask[j + 1] & p->mask[j + 2] & p->mask[j + 3]) == 0xff)
                (*cnt_slot(&ct, load_key(p->val + j, 4)))++;
    }
    /* 第二遍：每个模式选出现次数最少的 4 字节锚点；没有 4 字节的退回最长的短锚点 */
    for (uint32_t i = 0; i < db->npat; i++) {
        const struct df_kw_pat *p = &db->pats[i];
        unsigned best = 0, boff = 0, run = 0;
        uint32_t bcnt = UINT32_MAX;

        alen[i] = 0;
        if (p->base != buf)
            continue;
        for (unsigned j = 0; j + 4 <= p->len; j++)
            if ((p->mask[j] & p->mask[j + 1] & p->mask[j + 2] & p->mask[j + 3]) == 0xff) {
                uint32_t c = *cnt_slot(&ct, load_key(p->val + j, 4));
                if (c < bcnt) {
                    bcnt = c;
                    best = 4;
                    boff = j;
                }
            }
        if (best == 0) {
            for (unsigned j = 0; j < p->len; j++) {
                run = p->mask[j] == 0xff ? run + 1 : 0;
                if (run > best) {
                    best = run;
                    boff = j + 1 - run;
                }
            }
        }
        alen[i] = best ? best : 0xff;
        aoff[i] = (uint16_t)boff;
        if (best)
            cnt[best - 1]++;
    }
    for (int l = 0; l < 4; l++) {
        struct ref_tbl *t = &rb->tbl[l];
        uint32_t nb = 16, bits = 4;

        if (cnt[l] == 0)
            continue;
        while (nb < cnt[l] * 2) {
            nb <<= 1;
            bits++;
        }
        t->shift = 32 - bits;
        t->head = malloc(sizeof(uint32_t) * nb);
        t->ent = malloc(sizeof(struct ref_ent) * cnt[l]);
        t->filter = calloc(FILT_WORDS, sizeof(uint64_t));
        if (t->head == NULL || t->ent == NULL || t->filter == NULL)
            goto out;
        memset(t->head, 0xff, sizeof(uint32_t) * nb);
        rb->has |= (uint8_t)(1u << l);
    }
    rb->unanch = malloc(sizeof(uint32_t) * (db->npat + 1));
    if (rb->unanch == NULL)
        goto out;
    for (uint32_t i = 0; i < db->npat; i++) {
        const struct df_kw_pat *p = &db->pats[i];
        struct ref_tbl *t;
        struct ref_ent *e;
        uint32_t key, f, bkt;
        unsigned l;

        if (p->base != buf)
            continue;
        if (alen[i] == 0xff) {
            rb->unanch[rb->nunanch++] = i;
            continue;
        }
        l = alen[i];
        t = &rb->tbl[l - 1];
        key = load_key(p->val + aoff[i], l);
        f = key_filt(key);
        bkt = key_hash(key) >> t->shift;
        e = &t->ent[t->n];
        e->key = key;
        e->pat = i;
        e->aoff = aoff[i];
        e->next = t->head[bkt];
        t->head[bkt] = t->n++;
        t->filter[f >> 6] |= 1ull << (f & 63);
    }
    rc = 0;
out:
    free(alen);
    free(aoff);
    free(ct.key);
    free(ct.cnt);
    free(ct.used);
    return rc;
}

struct seen {
    uint32_t n;
    uint32_t id[64];
};

static inline int seen_add(struct seen *s, uint32_t id)
{
    for (uint32_t i = 0; i < s->n; i++)
        if (s->id[i] == id)
            return 0;
    if (s->n < DF_ARRAY_SIZE(s->id))
        s->id[s->n++] = id;
    return 1;
}

/* 命中过滤器后的慢路径：查 hash 链并验证 */
static int probe(const struct df_kw_db *db, const struct ref_tbl *t, uint32_t key, const uint8_t *d,
                 uint32_t len, uint32_t j, struct seen *seen, df_kw_hit_fn fn, void *ctx)
{
    for (uint32_t e = t->head[key_hash(key) >> t->shift]; e != NONE32; e = t->ent[e].next) {
        const struct df_kw_pat *p;
        if (t->ent[e].key != key)
            continue;
        p = &db->pats[t->ent[e].pat];
        if (verify(p, d, len, (int64_t)j - t->ent[e].aoff) && seen_add(seen, p->id) &&
            fn(p->id, p->opaque, ctx))
            return 1;
    }
    return 0;
}

static int ref_scan(const struct df_kw_db *db, unsigned buf, const uint8_t *d, uint32_t len,
                    df_kw_hit_fn fn, void *ctx)
{
    const struct ref_buf *rb = &db->ref[buf];
    struct seen seen;

    seen.n = 0;
    /* 常见情况：4 字节锚点，紧凑循环（试过 8 字节读拆 4 个 key、两级过滤器，都更慢） */
    if (rb->has & 8) {
        const struct ref_tbl *t = &rb->tbl[3];
        const uint64_t *filter = t->filter;
        for (uint32_t j = 0; j + 4 <= len; j++) {
            uint32_t key, f;
            memcpy(&key, d + j, 4);
            f = key_filt(key);
            if (DF_LIKELY(!(filter[f >> 6] & (1ull << (f & 63)))))
                continue;
            if (probe(db, t, key, d, len, j, &seen, fn, ctx))
                return 1;
        }
    }
    for (unsigned l = 1; l <= 3; l++) {
        const struct ref_tbl *t = &rb->tbl[l - 1];
        if (!(rb->has & (1u << (l - 1))))
            continue;
        for (uint32_t j = 0; j + l <= len; j++) {
            uint32_t key = j + 4 <= len ? load_key(d + j, 4) & key_mask[l] : load_key(d + j, l);
            uint32_t f = key_filt(key);
            if (!(t->filter[f >> 6] & (1ull << (f & 63))))
                continue;
            if (probe(db, t, key, d, len, j, &seen, fn, ctx))
                return 1;
        }
    }
    for (uint32_t u = 0; u < rb->nunanch; u++) {
        const struct df_kw_pat *p = &db->pats[rb->unanch[u]];
        uint32_t lo = 0, hi = len;

        if (p->mode == DF_KM_FIXED)
            lo = hi = p->off_lo;
        else if (p->mode == DF_KM_WINDOW)
            lo = p->off_lo, hi = p->off_hi;
        for (uint32_t st = lo; st <= hi && st + p->len <= len; st++)
            if (verify(p, d, len, st)) {
                if (seen_add(&seen, p->id) && fn(p->id, p->opaque, ctx))
                    return 1;
                break;
            }
    }
    return 0;
}

/* ---------------- 正则生成（Hyperscan） ---------------- */

static int put(char *out, int outlen, int pos, const char *s, int n)
{
    if (pos + n < outlen)
        memcpy(out + pos, s, (size_t)n);
    return pos + n;
}

static int put_hex(char *out, int outlen, int pos, unsigned b)
{
    static const char hx[] = "0123456789abcdef";
    char t[4] = {'\\', 'x', hx[(b >> 4) & 15], hx[b & 15]};
    return put(out, outlen, pos, t, 4);
}

int df_kw_to_regex(const struct df_kw_pat *p, char *out, int outlen)
{
    int pos = 0;

    for (unsigned i = 0; i < p->len; i++) {
        unsigned m = p->mask[i], v = p->val[i] & m;

        if (m == 0xff) {
            pos = put_hex(out, outlen, pos, v);
        } else if (m == 0) {
            pos = put(out, outlen, pos, ".", 1);
        } else {
            int b = 0;
            pos = put(out, outlen, pos, "[", 1);
            while (b < 256) {
                int a;
                if (((unsigned)b & m) != v) {
                    b++;
                    continue;
                }
                a = b;
                while (b + 1 < 256 && ((unsigned)(b + 1) & m) == v)
                    b++;
                pos = put_hex(out, outlen, pos, (unsigned)a);
                if (b > a) {
                    pos = put(out, outlen, pos, "-", 1);
                    pos = put_hex(out, outlen, pos, (unsigned)b);
                }
                b++;
            }
            pos = put(out, outlen, pos, "]", 1);
        }
    }
    if (pos < outlen)
        out[pos] = '\0';
    else if (outlen > 0)
        out[outlen - 1] = '\0';
    return pos;
}

#ifdef DF_HAVE_HYPERSCAN
static int is_literal(const struct df_kw_pat *p)
{
    for (unsigned i = 0; i < p->len; i++)
        if (p->mask[i] != 0xff)
            return 0;
    return 1;
}

static void hs_err(struct df_err *e, const struct df_kw_db *db, const unsigned *ids,
                   hs_compile_error_t *cerr)
{
    DF_ERRF(e, "hyperscan compile failed (pattern %u): %s",
            cerr && cerr->expression >= 0 ? db->pats[ids[cerr->expression]].id : 0,
            cerr ? cerr->message : "unknown");
    hs_free_compile_error(cerr);
}

static int hs_build_buf(struct df_kw_db *db, unsigned buf, struct df_err *e)
{
    uint32_t nre = 0, nlit = 0, kr = 0, kl = 0;
    char **expr = NULL;
    const char **lexpr = NULL;
    size_t *llen = NULL;
    unsigned *flags = NULL, *ids = NULL, *lflags = NULL, *lids = NULL;
    hs_expr_ext_t *ext = NULL;
    const hs_expr_ext_t **extp = NULL;
    hs_compile_error_t *cerr = NULL;
    int rc = -1;

    for (uint32_t i = 0; i < db->npat; i++)
        if (db->pats[i].base == buf) {
            if (is_literal(&db->pats[i]))
                nlit++;
            else
                nre++;
        }
    if (nre + nlit == 0)
        return 0;
    expr = calloc(nre + 1, sizeof(*expr));
    flags = calloc(nre + 1, sizeof(*flags));
    ids = calloc(nre + 1, sizeof(*ids));
    ext = calloc(nre + 1, sizeof(*ext));
    extp = calloc(nre + 1, sizeof(*extp));
    lexpr = calloc(nlit + 1, sizeof(*lexpr));
    llen = calloc(nlit + 1, sizeof(*llen));
    lflags = calloc(nlit + 1, sizeof(*lflags));
    lids = calloc(nlit + 1, sizeof(*lids));
    if (!expr || !flags || !ids || !ext || !extp || !lexpr || !llen || !lflags || !lids) {
        DF_ERRF(e, "out of memory");
        goto out;
    }
    for (uint32_t i = 0; i < db->npat; i++) {
        const struct df_kw_pat *p = &db->pats[i];
        int need;

        if (p->base != buf)
            continue;
        if (is_literal(p)) {
            lexpr[kl] = (const char *)p->val;
            llen[kl] = p->len;
            /* 有偏移约束的不能用 SINGLEMATCH：第一次出现在错误位置时会吞掉后面正确位置的命中 */
            lflags[kl] = p->mode == DF_KM_ANY ? HS_FLAG_SINGLEMATCH : 0;
            lids[kl] = i;
            kl++;
            continue;
        }
        need = df_kw_to_regex(p, NULL, 0) + 1;
        expr[kr] = malloc((size_t)need);
        if (expr[kr] == NULL) {
            DF_ERRF(e, "out of memory");
            goto out;
        }
        df_kw_to_regex(p, expr[kr], need);
        flags[kr] = HS_FLAG_DOTALL | HS_FLAG_SINGLEMATCH;
        ids[kr] = i;   /* Hyperscan 里用模式下标，回调时再映射回 id/opaque */
        if (p->mode == DF_KM_FIXED) {
            ext[kr].flags = HS_EXT_FLAG_MIN_OFFSET | HS_EXT_FLAG_MAX_OFFSET;
            ext[kr].min_offset = ext[kr].max_offset = (unsigned long long)p->off_lo + p->len;
            extp[kr] = &ext[kr];
        } else if (p->mode == DF_KM_WINDOW) {
            ext[kr].flags = HS_EXT_FLAG_MIN_OFFSET | HS_EXT_FLAG_MAX_OFFSET;
            ext[kr].min_offset = (unsigned long long)p->off_lo + p->len;
            ext[kr].max_offset = (unsigned long long)p->off_hi + p->len;
            extp[kr] = &ext[kr];
        }
        kr++;
    }
    if (nre && hs_compile_ext_multi((const char *const *)expr, flags, ids, extp, nre, HS_MODE_BLOCK,
                                    NULL, &db->hs[buf], &cerr) != HS_SUCCESS) {
        hs_err(e, db, ids, cerr);
        goto out;
    }
    if (nlit && hs_compile_lit_multi(lexpr, lflags, lids, llen, nlit, HS_MODE_BLOCK, NULL,
                                     &db->lit[buf], &cerr) != HS_SUCCESS) {
        hs_err(e, db, lids, cerr);
        goto out;
    }
    rc = 0;
out:
    if (expr)
        for (uint32_t i = 0; i < nre; i++)
            free(expr[i]);
    free(expr);
    free(flags);
    free(ids);
    free(ext);
    free(extp);
    free(lexpr);
    free(llen);
    free(lflags);
    free(lids);
    return rc;
}

struct hs_ctx {
    const struct df_kw_db *db;
    df_kw_hit_fn fn;
    void *ctx;
    struct seen seen;
};

static int hs_on_match(unsigned id, unsigned long long from, unsigned long long to,
                       unsigned fl, void *c)
{
    struct hs_ctx *hc = c;
    const struct df_kw_pat *p = &hc->db->pats[id];
    (void)from; (void)to; (void)fl;
    return hc->fn(p->id, p->opaque, hc->ctx);
}

/* 字面量库的回调：检查偏移约束并去重 */
static int hs_on_lit(unsigned id, unsigned long long from, unsigned long long to,
                     unsigned fl, void *c)
{
    struct hs_ctx *hc = c;
    const struct df_kw_pat *p = &hc->db->pats[id];
    (void)from; (void)fl;
    if (p->mode != DF_KM_ANY) {
        unsigned long long start = to - p->len;
        if (p->mode == DF_KM_FIXED ? start != p->off_lo : (start < p->off_lo || start > p->off_hi))
            return 0;
    }
    if (!seen_add(&hc->seen, p->id))
        return 0;
    return hc->fn(p->id, p->opaque, hc->ctx);
}
#endif

struct df_kw_db *df_kw_build(const struct df_kw_pat *pats, uint32_t n, unsigned nthreads,
                             int engine, struct df_err *e)
{
    struct df_kw_db *db = calloc(1, sizeof(*db));
    size_t bytes = 0;
    uint8_t *w;

    if (db == NULL) {
        DF_ERRF(e, "out of memory");
        return NULL;
    }
    if (engine == DF_KWE_AUTO)
        engine = df_kw_hs_available() ? DF_KWE_HYPERSCAN : DF_KWE_BUILTIN;
    if (engine == DF_KWE_HYPERSCAN && !df_kw_hs_available()) {
        DF_ERRF(e, "hyperscan support not compiled in");
        free(db);
        return NULL;
    }
    db->engine = engine;
    db->nthreads = nthreads ? nthreads : 1;
    for (uint32_t i = 0; i < n; i++) {
        if (pat_check(&pats[i], e) < 0) {
            free(db);
            return NULL;
        }
        bytes += 2u * pats[i].len;
    }
    db->pats = calloc(n ? n : 1, sizeof(*db->pats));
    db->store = malloc(bytes ? bytes : 1);
    if (db->pats == NULL || db->store == NULL) {
        DF_ERRF(e, "out of memory");
        df_kw_free(db);
        return NULL;
    }
    w = db->store;
    for (uint32_t i = 0; i < n; i++) {
        struct df_kw_pat *p = &db->pats[i];
        uint32_t end;

        *p = pats[i];
        memcpy(w, pats[i].val, p->len);
        p->val = w;
        w += p->len;
        memcpy(w, pats[i].mask, p->len);
        p->mask = w;
        w += p->len;
        db->bufs |= (uint8_t)(1u << p->base);
        end = p->mode == DF_KM_ANY ? UINT32_MAX
            : (uint32_t)(p->mode == DF_KM_FIXED ? p->off_lo : p->off_hi) + p->len;
        if (end > db->limit[p->base])
            db->limit[p->base] = end;
    }
    db->npat = n;

    for (unsigned b = 0; b < DF_KW_NBUF; b++) {
        if (!(db->bufs & (1u << b)))
            continue;
        if (engine == DF_KWE_BUILTIN) {
            if (ref_build(db, b) < 0) {
                DF_ERRF(e, "out of memory");
                df_kw_free(db);
                return NULL;
            }
        }
#ifdef DF_HAVE_HYPERSCAN
        else if (hs_build_buf(db, b, e) < 0) {
            df_kw_free(db);
            return NULL;
        }
#endif
    }
#ifdef DF_HAVE_HYPERSCAN
    if (engine == DF_KWE_HYPERSCAN) {
        hs_scratch_t *proto = NULL;

        db->scratch = calloc(db->nthreads, sizeof(*db->scratch));
        if (db->scratch == NULL) {
            DF_ERRF(e, "out of memory");
            df_kw_free(db);
            return NULL;
        }
        for (unsigned b = 0; b < DF_KW_NBUF; b++)
            if ((db->hs[b] && hs_alloc_scratch(db->hs[b], &proto) != HS_SUCCESS) ||
                (db->lit[b] && hs_alloc_scratch(db->lit[b], &proto) != HS_SUCCESS)) {
                DF_ERRF(e, "hyperscan scratch allocation failed");
                hs_free_scratch(proto);
                df_kw_free(db);
                return NULL;
            }
        for (unsigned t = 0; proto && t < db->nthreads; t++)
            if (hs_clone_scratch(proto, &db->scratch[t]) != HS_SUCCESS) {
                DF_ERRF(e, "hyperscan scratch clone failed");
                hs_free_scratch(proto);
                df_kw_free(db);
                return NULL;
            }
        hs_free_scratch(proto);
    }
#endif
    return db;
}

void df_kw_free(struct df_kw_db *db)
{
    if (db == NULL)
        return;
    for (unsigned b = 0; b < DF_KW_NBUF; b++)
        ref_free(&db->ref[b]);
#ifdef DF_HAVE_HYPERSCAN
    for (unsigned b = 0; b < DF_KW_NBUF; b++) {
        hs_free_database(db->hs[b]);
        hs_free_database(db->lit[b]);
    }
    if (db->scratch)
        for (unsigned t = 0; t < db->nthreads; t++)
            hs_free_scratch(db->scratch[t]);
    free(db->scratch);
#endif
    free(db->pats);
    free(db->store);
    free(db);
}

int df_kw_scan(const struct df_kw_db *db, unsigned thread, unsigned buf,
               const uint8_t *data, uint32_t len, df_kw_hit_fn fn, void *ctx)
{
    if (db == NULL || buf >= DF_KW_NBUF || !(db->bufs & (1u << buf)) || len == 0)
        return 0;
    if (len > db->limit[buf])
        len = db->limit[buf];
#ifdef DF_HAVE_HYPERSCAN
    if (db->engine == DF_KWE_HYPERSCAN) {
        struct hs_ctx hc;
        hs_error_t r = HS_SUCCESS;

        if (thread >= db->nthreads)
            return -1;
        hc.db = db;
        hc.fn = fn;
        hc.ctx = ctx;
        hc.seen.n = 0;
        if (db->lit[buf])
            r = hs_scan(db->lit[buf], (const char *)data, len, 0, db->scratch[thread], hs_on_lit, &hc);
        if (r == HS_SUCCESS && db->hs[buf])
            r = hs_scan(db->hs[buf], (const char *)data, len, 0, db->scratch[thread], hs_on_match, &hc);
        return r == HS_SUCCESS ? 0 : (r == HS_SCAN_TERMINATED ? 1 : -1);
    }
#endif
    (void)thread;
    return ref_scan(db, buf, data, len, fn, ctx);
}
