/* SPDX-License-Identifier: BSD-3-Clause */
#include <stdlib.h>
#include <string.h>

#include "rule/df_kw.h"
#include "rule/df_rule.h"

#ifdef DF_HAVE_HYPERSCAN
#include <hs/hs.h>
#endif

#define NONE32 0xffffffffu

/* ---------------- 内置匹配器：锚点过滤 + 验证 ---------------- */

struct ref_ent {
    uint32_t key;
    uint32_t next;
    uint32_t pat;
    uint16_t aoff;
};

struct ref_tbl {
    uint32_t        mask;      /* 桶数 - 1 */
    uint32_t       *head;
    struct ref_ent *ent;
    uint32_t        n;
    uint64_t        filter[1024];   /* 65536 位 */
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
    hs_database_t    *hs[DF_KW_NBUF];
    hs_scratch_t    **scratch;
#endif
};

static inline uint32_t load_key(const uint8_t *p, unsigned l)
{
    uint32_t k = 0;
    memcpy(&k, p, l);
    return k;
}

static inline uint32_t key_hash(uint32_t k) { return k * 0x9E3779B1u; }
static inline uint32_t key_filt(uint32_t k) { return (k * 0x85EBCA6Bu) >> 16; }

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
    }
    free(rb->unanch);
}

static int ref_build(struct df_kw_db *db, unsigned buf)
{
    struct ref_buf *rb = &db->ref[buf];
    uint32_t cnt[4] = {0};
    uint32_t *apat = malloc(sizeof(uint32_t) * db->npat * 2 + 8);
    uint32_t na = 0;

    if (apat == NULL)
        return -1;
    memset(rb, 0, sizeof(*rb));
    /* 第一遍：为每个模式选锚点（最长的连续全掩码字节段，最长 4） */
    for (uint32_t i = 0; i < db->npat; i++) {
        const struct df_kw_pat *p = &db->pats[i];
        unsigned best = 0, boff = 0, run = 0;

        if (p->base != buf)
            continue;
        for (unsigned j = 0; j < p->len; j++) {
            run = p->mask[j] == 0xff ? run + 1 : 0;
            if (run > best && best < 4) {
                best = run > 4 ? 4 : run;
                boff = j + 1 - best;
            }
        }
        if (best == 0) {
            apat[na++] = i | 0x80000000u;
            continue;
        }
        apat[na++] = i | ((best - 1) << 28);
        apat[na++] = boff;
        cnt[best - 1]++;
    }
    for (int l = 0; l < 4; l++) {
        struct ref_tbl *t = &rb->tbl[l];
        uint32_t nb = 16;

        if (cnt[l] == 0)
            continue;
        while (nb < cnt[l] * 2)
            nb <<= 1;
        t->mask = nb - 1;
        t->head = malloc(sizeof(uint32_t) * nb);
        t->ent = malloc(sizeof(struct ref_ent) * cnt[l]);
        if (t->head == NULL || t->ent == NULL) {
            free(apat);
            return -1;
        }
        memset(t->head, 0xff, sizeof(uint32_t) * nb);
        rb->has |= (uint8_t)(1u << l);
    }
    rb->unanch = malloc(sizeof(uint32_t) * (db->npat + 1));
    if (rb->unanch == NULL) {
        free(apat);
        return -1;
    }
    for (uint32_t a = 0; a < na;) {
        uint32_t v = apat[a++];
        if (v & 0x80000000u) {
            rb->unanch[rb->nunanch++] = v & 0x0fffffffu;
            continue;
        }
        {
            unsigned l = (v >> 28) & 3;
            uint32_t pi = v & 0x0fffffffu, aoff = apat[a++];
            struct ref_tbl *t = &rb->tbl[l];
            const struct df_kw_pat *p = &db->pats[pi];
            uint32_t key = load_key(p->val + aoff, l + 1);
            uint32_t b = key_hash(key) & t->mask, f = key_filt(key);
            struct ref_ent *e = &t->ent[t->n];

            e->key = key;
            e->pat = pi;
            e->aoff = (uint16_t)aoff;
            e->next = t->head[b];
            t->head[b] = t->n++;
            t->filter[f >> 6] |= 1ull << (f & 63);
        }
    }
    free(apat);
    return 0;
}

struct seen {
    uint32_t n;
    uint32_t id[64];
};

static int seen_add(struct seen *s, uint32_t id)
{
    for (uint32_t i = 0; i < s->n; i++)
        if (s->id[i] == id)
            return 0;
    if (s->n < DF_ARRAY_SIZE(s->id))
        s->id[s->n++] = id;
    return 1;
}

static int ref_scan(const struct df_kw_db *db, unsigned buf, const uint8_t *d, uint32_t len,
                    df_kw_hit_fn fn, void *ctx)
{
    const struct ref_buf *rb = &db->ref[buf];
    struct seen seen;

    seen.n = 0;
    for (uint32_t j = 0; j < len; j++) {
        for (unsigned l = 0; l < 4; l++) {
            const struct ref_tbl *t = &rb->tbl[l];
            uint32_t key, f;

            if (!(rb->has & (1u << l)) || j + l + 1 > len)
                continue;
            key = load_key(d + j, l + 1);
            f = key_filt(key);
            if (!(t->filter[f >> 6] & (1ull << (f & 63))))
                continue;
            for (uint32_t e = t->head[key_hash(key) & t->mask]; e != NONE32; e = t->ent[e].next) {
                const struct df_kw_pat *p;
                if (t->ent[e].key != key)
                    continue;
                p = &db->pats[t->ent[e].pat];
                if (verify(p, d, len, (int64_t)j - t->ent[e].aoff) && seen_add(&seen, p->id) &&
                    fn(p->id, p->opaque, ctx))
                    return 1;
            }
        }
    }
    for (uint32_t u = 0; u < rb->nunanch; u++) {
        const struct df_kw_pat *p = &db->pats[rb->unanch[u]];
        uint32_t lo = 0, hi = len;

        if (p->mode == DF_KM_FIXED)
            lo = hi = p->off_lo;
        else if (p->mode == DF_KM_WINDOW)
            lo = p->off_lo, hi = p->off_hi;
        for (uint32_t s = lo; s <= hi && s + p->len <= len; s++)
            if (verify(p, d, len, s)) {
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
static int hs_build_buf(struct df_kw_db *db, unsigned buf, struct df_err *e)
{
    uint32_t n = 0, k = 0;
    char **expr = NULL;
    unsigned *flags = NULL, *ids = NULL;
    hs_expr_ext_t *ext = NULL;
    const hs_expr_ext_t **extp = NULL;
    hs_compile_error_t *cerr = NULL;
    int rc = -1;

    for (uint32_t i = 0; i < db->npat; i++)
        n += db->pats[i].base == buf;
    if (n == 0)
        return 0;
    expr = calloc(n, sizeof(*expr));
    flags = calloc(n, sizeof(*flags));
    ids = calloc(n, sizeof(*ids));
    ext = calloc(n, sizeof(*ext));
    extp = calloc(n, sizeof(*extp));
    if (!expr || !flags || !ids || !ext || !extp) {
        DF_ERRF(e, "out of memory");
        goto out;
    }
    for (uint32_t i = 0; i < db->npat; i++) {
        const struct df_kw_pat *p = &db->pats[i];
        int need;

        if (p->base != buf)
            continue;
        need = df_kw_to_regex(p, NULL, 0) + 1;
        expr[k] = malloc((size_t)need);
        if (expr[k] == NULL) {
            DF_ERRF(e, "out of memory");
            goto out;
        }
        df_kw_to_regex(p, expr[k], need);
        flags[k] = HS_FLAG_DOTALL | HS_FLAG_SINGLEMATCH;
        ids[k] = i;   /* Hyperscan 里用模式下标，回调时再映射回 id/opaque */
        if (p->mode == DF_KM_FIXED) {
            ext[k].flags = HS_EXT_FLAG_MIN_OFFSET | HS_EXT_FLAG_MAX_OFFSET;
            ext[k].min_offset = ext[k].max_offset = (unsigned long long)p->off_lo + p->len;
            extp[k] = &ext[k];
        } else if (p->mode == DF_KM_WINDOW) {
            ext[k].flags = HS_EXT_FLAG_MIN_OFFSET | HS_EXT_FLAG_MAX_OFFSET;
            ext[k].min_offset = (unsigned long long)p->off_lo + p->len;
            ext[k].max_offset = (unsigned long long)p->off_hi + p->len;
            extp[k] = &ext[k];
        }
        k++;
    }
    if (hs_compile_ext_multi((const char *const *)expr, flags, ids, extp, n, HS_MODE_BLOCK,
                             NULL, &db->hs[buf], &cerr) != HS_SUCCESS) {
        DF_ERRF(e, "hyperscan compile failed (pattern %u): %s",
                cerr && cerr->expression >= 0 ? db->pats[ids[cerr->expression]].id : 0,
                cerr ? cerr->message : "unknown");
        hs_free_compile_error(cerr);
        goto out;
    }
    rc = 0;
out:
    if (expr)
        for (uint32_t i = 0; i < n; i++)
            free(expr[i]);
    free(expr);
    free(flags);
    free(ids);
    free(ext);
    free(extp);
    return rc;
}

struct hs_ctx {
    const struct df_kw_db *db;
    df_kw_hit_fn fn;
    void *ctx;
};

static int hs_on_match(unsigned id, unsigned long long from, unsigned long long to,
                       unsigned fl, void *c)
{
    struct hs_ctx *hc = c;
    const struct df_kw_pat *p = &hc->db->pats[id];
    (void)from; (void)to; (void)fl;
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
            if (db->hs[b] && hs_alloc_scratch(db->hs[b], &proto) != HS_SUCCESS) {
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
    for (unsigned b = 0; b < DF_KW_NBUF; b++)
        hs_free_database(db->hs[b]);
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
        struct hs_ctx hc = {db, fn, ctx};
        hs_error_t r;

        if (thread >= db->nthreads)
            return -1;
        r = hs_scan(db->hs[buf], (const char *)data, len, 0, db->scratch[thread], hs_on_match, &hc);
        return r == HS_SUCCESS ? 0 : (r == HS_SCAN_TERMINATED ? 1 : -1);
    }
#endif
    (void)thread;
    return ref_scan(db, buf, data, len, fn, ctx);
}
