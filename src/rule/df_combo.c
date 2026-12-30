/* SPDX-License-Identifier: BSD-3-Clause */
#include <stdlib.h>
#include <string.h>

#include "rule/df_combo.h"

struct ccond {
    uint8_t  type;
    uint8_t  neg;
    uint8_t  clause;
    uint8_t  pad;
    uint32_t arg;      /* 原子 ridx，或 masks[] 下标 */
};

struct combo {
    uint32_t ridx;
    uint32_t cond_off;
    uint8_t  ncond;
    uint8_t  clauses;  /* 位图：用到的分支 */
};

struct aidx {          /* 原子 -> 以它为肯定条件的组合规则 */
    uint32_t atom;     /* 0 表示空槽 */
    uint32_t off;
    uint32_t n;
};

struct df_combo_db {
    struct combo        *combos;
    uint32_t             ncombo;
    struct ccond        *conds;
    struct df_mask_spec *masks;
    struct aidx         *idx;
    uint32_t             idx_mask;
    uint32_t            *list;
};

static uint32_t ahash(uint32_t a) { return a * 0x9E3779B1u; }

static struct aidx *aslot(struct aidx *tab, uint32_t mask, uint32_t atom)
{
    for (uint32_t i = ahash(atom) & mask;; i = (i + 1) & mask)
        if (tab[i].atom == atom || tab[i].atom == 0)
            return &tab[i];
}

static const struct aidx *afind(const struct df_combo_db *db, uint32_t atom)
{
    for (uint32_t i = ahash(atom) & db->idx_mask;; i = (i + 1) & db->idx_mask) {
        if (db->idx[i].atom == atom)
            return &db->idx[i];
        if (db->idx[i].atom == 0)
            return NULL;
    }
}

static int is_atom(uint8_t t) { return t == DF_CT_KW || t == DF_CT_HOST || t == DF_CT_SNI || t == DF_CT_URL; }

struct df_combo_db *df_combo_build(const struct df_combo_in *in, uint32_t n, struct df_err *e)
{
    struct df_combo_db *db = calloc(1, sizeof(*db));
    uint32_t nc = 0, nm = 0, ntrig = 0, cap = 16, pos = 0;

    if (db == NULL)
        goto oom;
    for (uint32_t i = 0; i < n; i++) {
        const struct df_combo_spec *s = in[i].spec;
        uint8_t used = 0, trig = 0;

        if (s->ncond == 0 || s->ncond > DF_COMBO_MAX_COND) {
            DF_ERRF(e, "combo rule %u: needs 1..%d conditions", in[i].ridx, DF_COMBO_MAX_COND);
            goto fail;
        }
        for (unsigned c = 0; c < s->ncond; c++) {
            const struct df_cond *d = &s->cond[c];
            if (d->clause >= DF_COMBO_MAX_CLAUSE) {
                DF_ERRF(e, "combo rule %u: at most %d OR branches", in[i].ridx, DF_COMBO_MAX_CLAUSE);
                goto fail;
            }
            used |= (uint8_t)(1u << d->clause);
            if (is_atom(d->type)) {
                if (!df_ridx_valid(d->atom)) {
                    DF_ERRF(e, "combo rule %u: condition %u has no atom", in[i].ridx, c);
                    goto fail;
                }
                if (!d->neg) {
                    trig |= (uint8_t)(1u << d->clause);
                    ntrig++;
                }
            } else if (d->type == DF_CT_MASK) {
                nm++;
            } else {
                DF_ERRF(e, "combo rule %u: bad condition type", in[i].ridx);
                goto fail;
            }
        }
        if (trig != used) {
            DF_ERRF(e, "combo rule %u: every branch needs at least one positive keyword/host/sni/url condition",
                    in[i].ridx);
            goto fail;
        }
        nc += s->ncond;
    }
    db->combos = calloc(n ? n : 1, sizeof(*db->combos));
    db->conds = calloc(nc ? nc : 1, sizeof(*db->conds));
    db->masks = calloc(nm ? nm : 1, sizeof(*db->masks));
    db->list = calloc(ntrig ? ntrig : 1, sizeof(*db->list));
    while (cap < ntrig * 2 + 2)
        cap <<= 1;
    db->idx = calloc(cap, sizeof(*db->idx));
    db->idx_mask = cap - 1;
    if (!db->combos || !db->conds || !db->masks || !db->list || !db->idx)
        goto oom;

    nc = nm = 0;
    for (uint32_t i = 0; i < n; i++) {
        const struct df_combo_spec *s = in[i].spec;
        struct combo *cb = &db->combos[i];

        cb->ridx = in[i].ridx;
        cb->cond_off = nc;
        cb->ncond = s->ncond;
        for (unsigned c = 0; c < s->ncond; c++) {
            const struct df_cond *d = &s->cond[c];
            struct ccond *cc = &db->conds[nc++];

            cc->type = d->type;
            cc->neg = d->neg;
            cc->clause = d->clause;
            cb->clauses |= (uint8_t)(1u << d->clause);
            if (d->type == DF_CT_MASK) {
                db->masks[nm] = d->u.m;
                cc->arg = nm++;
            } else {
                cc->arg = d->atom;
                if (!d->neg) {
                    struct aidx *a = aslot(db->idx, db->idx_mask, d->atom);
                    a->atom = d->atom;
                    a->n++;
                }
            }
        }
    }
    db->ncombo = n;
    /* 计算每个原子在 list 中的起点，再填充 */
    for (uint32_t i = 0; i <= db->idx_mask; i++) {
        if (db->idx[i].atom == 0)
            continue;
        db->idx[i].off = pos;
        pos += db->idx[i].n;
        db->idx[i].n = 0;
    }
    for (uint32_t i = 0; i < n; i++)
        for (unsigned c = 0; c < db->combos[i].ncond; c++) {
            const struct ccond *cc = &db->conds[db->combos[i].cond_off + c];
            struct aidx *a;
            if (!is_atom(cc->type) || cc->neg)
                continue;
            a = aslot(db->idx, db->idx_mask, cc->arg);
            db->list[a->off + a->n++] = i;
        }
    return db;
oom:
    DF_ERRF(e, "out of memory");
fail:
    df_combo_free(db);
    return NULL;
}

void df_combo_free(struct df_combo_db *db)
{
    if (db == NULL)
        return;
    free(db->combos);
    free(db->conds);
    free(db->masks);
    free(db->idx);
    free(db->list);
    free(db);
}

uint32_t df_combo_count(const struct df_combo_db *db) { return db ? db->ncombo : 0; }

static int has_atom(const uint32_t *atoms, unsigned n, uint32_t a)
{
    for (unsigned i = 0; i < n; i++)
        if (atoms[i] == a)
            return 1;
    return 0;
}

void df_combo_eval(const struct df_combo_db *db, const uint32_t *atoms, unsigned natoms,
                   const struct df_pkt_meta *m, int inner, const uint8_t *pkt,
                   df_combo_fn fn, void *ctx)
{
    uint32_t done[64];
    unsigned ndone = 0;

    if (db == NULL || db->ncombo == 0)
        return;
    for (unsigned a = 0; a < natoms; a++) {
        const struct aidx *ix = afind(db, atoms[a]);

        if (ix == NULL)
            continue;
        for (uint32_t k = 0; k < ix->n; k++) {
            uint32_t ci = db->list[ix->off + k];
            const struct combo *cb = &db->combos[ci];
            int ok = 1, seen = 0;

            for (unsigned d = 0; d < ndone; d++)
                if (done[d] == ci) {
                    seen = 1;
                    break;
                }
            if (seen)
                continue;
            if (ndone < DF_ARRAY_SIZE(done))
                done[ndone++] = ci;
            {
                uint8_t alive = cb->clauses;   /* 还没有被否决的分支 */
                for (unsigned c = 0; c < cb->ncond && alive; c++) {
                    const struct ccond *cc = &db->conds[cb->cond_off + c];
                    int r;
                    if (!(alive & (1u << cc->clause)))
                        continue;
                    r = cc->type == DF_CT_MASK ? df_mask_match(&db->masks[cc->arg], m, inner, pkt)
                                               : has_atom(atoms, natoms, cc->arg);
                    if (cc->neg ? r : !r)
                        alive &= (uint8_t)~(1u << cc->clause);
                }
                ok = alive != 0;
            }
            if (ok)
                fn(cb->ridx, ctx);
        }
    }
}
