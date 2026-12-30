/* SPDX-License-Identifier: BSD-3-Clause */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <rte_errno.h>
#include <rte_hash.h>
#include <rte_hash_crc.h>
#include <rte_malloc.h>
#include <rte_rcu_qsbr.h>

#include "rule/df_exact.h"

/* 8 字节对齐：rte_hash_crc 按 8 字节读取 key */
struct df_ek4 {
    uint8_t  sip[4], dip[4];
    uint16_t sport, dport;
    uint8_t  proto;
    uint8_t  pad[3];
} __attribute__((aligned(8)));

struct df_ek6 {
    uint8_t  sip[16], dip[16];
    uint16_t sport, dport;
    uint8_t  proto;
    uint8_t  pad[3];
} __attribute__((aligned(8)));

struct df_exact {
    struct rte_hash  *h4, *h6;
    struct df_xslot  *slots;       /* 下标 0 不用 */
    uint32_t          nslots;
    uint32_t         *freel;
    uint32_t          nfree;
    uint32_t          n4, n6;
};

static void mk4(struct df_ek4 *k, const struct df_key5 *s)
{
    memset(k, 0, sizeof(*k));
    memcpy(k->sip, s->sip, 4);
    memcpy(k->dip, s->dip, 4);
    k->sport = s->sport;
    k->dport = s->dport;
    k->proto = s->proto;
}

static void mk6(struct df_ek6 *k, const struct df_key5 *s)
{
    memset(k, 0, sizeof(*k));
    memcpy(k->sip, s->sip, 16);
    memcpy(k->dip, s->dip, 16);
    k->sport = s->sport;
    k->dport = s->dport;
    k->proto = s->proto;
}

/* RCU 宽限期过后由 rte_hash 回调：回收槽位 */
static void free_slot(void *p, void *key_data)
{
    struct df_exact *x = p;
    uint32_t idx = (uint32_t)(uintptr_t)key_data;

    memset(&x->slots[idx], 0, sizeof(x->slots[idx]));
    x->freel[x->nfree++] = idx;
}

static struct rte_hash *mkhash(const char *name, const char *sfx, uint32_t cap, uint32_t klen,
                               int socket, struct rte_rcu_qsbr *qs, struct df_exact *x,
                               struct df_err *e)
{
    char nm[RTE_HASH_NAMESIZE];
    struct rte_hash_parameters hp;
    struct rte_hash *h;

    snprintf(nm, sizeof(nm), "%s_%s", name, sfx);
    memset(&hp, 0, sizeof(hp));
    hp.name = nm;
    hp.entries = cap < 64 ? 64 : cap;
    hp.key_len = klen;
    hp.hash_func = rte_hash_crc;
    hp.socket_id = socket;
    hp.extra_flag = RTE_HASH_EXTRA_FLAGS_RW_CONCURRENCY_LF;
    h = rte_hash_create(&hp);
    if (h == NULL) {
        DF_ERRF(e, "rte_hash_create(%s, %u) failed: %s", nm, cap, rte_strerror(rte_errno));
        return NULL;
    }
    if (qs) {
        struct rte_hash_rcu_config rc;

        memset(&rc, 0, sizeof(rc));
        rc.v = qs;
        rc.mode = RTE_HASH_QSBR_MODE_DQ;
        rc.key_data_ptr = x;
        rc.free_key_data_func = free_slot;
        if (rte_hash_rcu_qsbr_add(h, &rc) != 0) {
            DF_ERRF(e, "rte_hash_rcu_qsbr_add(%s) failed", nm);
            rte_hash_free(h);
            return NULL;
        }
    }
    return h;
}

struct df_exact *df_exact_create(const char *name, uint32_t cap4, uint32_t cap6,
                                 struct rte_rcu_qsbr *qs, int socket, struct df_err *e)
{
    struct df_exact *x = rte_zmalloc_socket("df_exact", sizeof(*x), 64, socket);
    /* 预留 25% 余量，降低 cuckoo 插入失败概率 */
    uint32_t c4 = cap4 + cap4 / 4, c6 = cap6 + cap6 / 4;

    if (x == NULL) {
        DF_ERRF(e, "out of memory");
        return NULL;
    }
    x->nslots = c4 + c6 + 129;
    x->slots = rte_zmalloc_socket("df_exact_slots", sizeof(*x->slots) * x->nslots, 64, socket);
    x->freel = rte_malloc_socket("df_exact_free", sizeof(uint32_t) * x->nslots, 64, socket);
    if (x->slots == NULL || x->freel == NULL) {
        DF_ERRF(e, "out of memory for %u exact slots", x->nslots);
        df_exact_free(x);
        return NULL;
    }
    for (uint32_t i = x->nslots - 1; i >= 1; i--)
        x->freel[x->nfree++] = i;
    x->h4 = mkhash(name, "x4", c4, sizeof(struct df_ek4), socket, qs, x, e);
    x->h6 = x->h4 ? mkhash(name, "x6", c6, sizeof(struct df_ek6), socket, qs, x, e) : NULL;
    if (x->h6 == NULL) {
        df_exact_free(x);
        return NULL;
    }
    return x;
}

void df_exact_free(struct df_exact *x)
{
    if (x == NULL)
        return;
    rte_hash_free(x->h4);
    rte_hash_free(x->h6);
    rte_free(x->slots);
    rte_free(x->freel);
    rte_free(x);
}

static int lookup1(const struct df_exact *x, const struct df_key5 *k, uint32_t *idx)
{
    struct df_ek4 k4;
    struct df_ek6 k6;
    void *data;
    int r;

    if (k->family == DF_AF_V4) {
        mk4(&k4, k);
        r = rte_hash_lookup_data(x->h4, &k4, &data);
    } else if (k->family == DF_AF_V6) {
        mk6(&k6, k);
        r = rte_hash_lookup_data(x->h6, &k6, &data);
    } else {
        return -EINVAL;
    }
    if (r < 0)
        return r;
    *idx = (uint32_t)(uintptr_t)data;
    return 0;
}

uint32_t df_exact_get(const struct df_exact *x, const struct df_key5 *k, unsigned user)
{
    uint32_t idx;

    if (user >= DF_MAX_USER || lookup1(x, k, &idx) < 0)
        return 0;
    return __atomic_load_n(&x->slots[idx].r[user], __ATOMIC_RELAXED);
}

int df_exact_set(struct df_exact *x, const struct df_key5 *k, unsigned user, uint32_t ridx,
                 struct df_err *e)
{
    struct df_ek4 k4;
    struct df_ek6 k6;
    const void *key;
    struct rte_hash *h;
    uint32_t idx;
    int r;

    if (user >= DF_MAX_USER) {
        DF_ERRF(e, "bad user");
        return -EINVAL;
    }
    if (k->family == DF_AF_V4) {
        mk4(&k4, k);
        key = &k4;
        h = x->h4;
    } else if (k->family == DF_AF_V6) {
        mk6(&k6, k);
        key = &k6;
        h = x->h6;
    } else {
        DF_ERRF(e, "exact rule needs an IPv4 or IPv6 address");
        return -EINVAL;
    }

    r = lookup1(x, k, &idx);
    if (r == 0) {
        struct df_xslot *s = &x->slots[idx];
        int empty = 1;

        __atomic_store_n(&s->r[user], ridx, __ATOMIC_RELEASE);
        for (unsigned u = 0; u < DF_MAX_USER; u++)
            empty &= s->r[u] == 0;
        if (empty) {
            if (rte_hash_del_key(h, key) < 0) {
                DF_ERRF(e, "exact delete failed");
                return -EIO;
            }
            __atomic_fetch_sub(k->family == DF_AF_V4 ? &x->n4 : &x->n6, 1, __ATOMIC_RELAXED);
        }
        return 0;
    }
    if (ridx == 0)
        return 0;
    if (x->nfree == 0) {
        DF_ERRF(e, "exact rule table full");
        return -ENOSPC;
    }
    idx = x->freel[--x->nfree];
    memset(&x->slots[idx], 0, sizeof(x->slots[idx]));
    x->slots[idx].r[user] = ridx;
    r = rte_hash_add_key_data(h, key, (void *)(uintptr_t)idx);
    if (r < 0) {
        x->freel[x->nfree++] = idx;
        DF_ERRF(e, "exact rule table full (hash insert failed: %d)", r);
        return -ENOSPC;
    }
    __atomic_fetch_add(k->family == DF_AF_V4 ? &x->n4 : &x->n6, 1, __ATOMIC_RELEASE);
    return 0;
}

void df_exact_counts(const struct df_exact *x, uint32_t *n4, uint32_t *n6)
{
    *n4 = __atomic_load_n(&x->n4, __ATOMIC_RELAXED);
    *n6 = __atomic_load_n(&x->n6, __ATOMIC_RELAXED);
}

void df_exact_lookup(const struct df_exact *x, const struct df_key5 *const *keys, unsigned n,
                     const struct df_xslot **out)
{
    struct df_ek4 k4[RTE_HASH_LOOKUP_BULK_MAX];
    struct df_ek6 k6[RTE_HASH_LOOKUP_BULK_MAX];
    const void *p4[RTE_HASH_LOOKUP_BULK_MAX], *p6[RTE_HASH_LOOKUP_BULK_MAX];
    uint8_t i4[RTE_HASH_LOOKUP_BULK_MAX], i6[RTE_HASH_LOOKUP_BULK_MAX];
    void *d4[RTE_HASH_LOOKUP_BULK_MAX], *d6[RTE_HASH_LOOKUP_BULK_MAX];
    unsigned n4 = 0, n6 = 0;
    uint64_t hit;

    for (unsigned i = 0; i < n; i++) {
        out[i] = NULL;
        if (keys[i] == NULL)
            continue;
        if (keys[i]->family == DF_AF_V4) {
            mk4(&k4[n4], keys[i]);
            p4[n4] = &k4[n4];
            i4[n4++] = (uint8_t)i;
        } else if (keys[i]->family == DF_AF_V6) {
            mk6(&k6[n6], keys[i]);
            p6[n6] = &k6[n6];
            i6[n6++] = (uint8_t)i;
        }
    }
    if (n4 && __atomic_load_n(&x->n4, __ATOMIC_RELAXED)) {
        hit = 0;
        rte_hash_lookup_bulk_data(x->h4, p4, n4, &hit, d4);
        for (unsigned j = 0; j < n4; j++)
            if (hit & (1ull << j))
                out[i4[j]] = &x->slots[(uint32_t)(uintptr_t)d4[j]];
    }
    if (n6 && __atomic_load_n(&x->n6, __ATOMIC_RELAXED)) {
        hit = 0;
        rte_hash_lookup_bulk_data(x->h6, p6, n6, &hit, d6);
        for (unsigned j = 0; j < n6; j++)
            if (hit & (1ull << j))
                out[i6[j]] = &x->slots[(uint32_t)(uintptr_t)d6[j]];
    }
}
