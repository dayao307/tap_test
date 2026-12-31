/* SPDX-License-Identifier: BSD-3-Clause */
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include <rte_errno.h>
#include <rte_hash.h>
#include <rte_hash_crc.h>
#include <rte_malloc.h>
#include <rte_prefetch.h>

#include "flow/df_flow.h"

#define WHEEL_BITS 12
#define WHEEL_SIZE (1u << WHEEL_BITS)   /* 4096 秒，超时时间必须小于它 */
#define WHEEL_MASK (WHEEL_SIZE - 1)
#define SCAN_END   0xffffffffu                /* 当前槽已遍历到末尾 */

struct df_flow_tbl {
    struct rte_hash   *h;
    struct df_flow    *f;
    uint32_t           nf;          /* f[] 大小 */
    uint32_t           count;
    uint32_t           wheel[WHEEL_SIZE];   /* 链表头（下标 + 1） */
    uint32_t           cur;         /* 正在处理的秒 */
    uint32_t           scan;        /* 当前槽内下一个要检查的元素（下标 + 1），0 表示从表头开始 */
    uint8_t           *used;        /* 位置是否有效 */
    df_flow_expire_fn  cb;
    void              *cb_ctx;
};

_Static_assert(sizeof(struct df_fkey) == 40, "flow key must be 40 bytes");
_Static_assert(sizeof(struct df_flow) % 64 == 0, "flow entry must be cache-line sized");
_Static_assert(offsetof(struct df_flow, gen) == 64, "hot fields must stay in the first cache lines");
_Static_assert(offsetof(struct df_flow, xgen) == 128 && offsetof(struct df_flow, dyn) == 192,
               "per-packet fields must stay in cache lines 0-3");
_Static_assert(sizeof(struct df_flow) == 384, "flow entry is 6 cache lines");

int df_fkey_make(struct df_fkey *fk, const struct df_key5 *k)
{
    unsigned alen = k->family == DF_AF_V6 ? 16 : 4;
    int c = memcmp(k->sip, k->dip, alen);
    int swap = c > 0 || (c == 0 && k->sport > k->dport);

    memset(fk, 0, sizeof(*fk));
    fk->proto = k->proto;
    fk->family = k->family;
    if (!swap) {
        memcpy(fk->a, k->sip, alen);
        memcpy(fk->b, k->dip, alen);
        fk->pa = k->sport;
        fk->pb = k->dport;
    } else {
        memcpy(fk->a, k->dip, alen);
        memcpy(fk->b, k->sip, alen);
        fk->pa = k->dport;
        fk->pb = k->sport;
    }
    return swap;
}

uint32_t df_fkey_hash(const struct df_fkey *fk)
{
    return rte_hash_crc(fk, sizeof(*fk), 0x5bd1e995);
}

struct df_flow_tbl *df_flow_create(const char *name, uint32_t capacity, int socket,
                                   struct df_err *e)
{
    struct rte_hash_parameters hp;
    struct df_flow_tbl *t = rte_zmalloc_socket("df_flow_tbl", sizeof(*t), 64, socket);
    int32_t maxid;

    if (t == NULL) {
        DF_ERRF(e, "out of memory");
        return NULL;
    }
    memset(&hp, 0, sizeof(hp));
    hp.name = name;
    hp.entries = capacity < 1024 ? 1024 : capacity;
    hp.key_len = sizeof(struct df_fkey);
    hp.hash_func = rte_hash_crc;
    hp.hash_func_init_val = 0x5bd1e995;
    hp.socket_id = socket;
    t->h = rte_hash_create(&hp);
    if (t->h == NULL) {
        DF_ERRF(e, "flow hash create failed: %s", rte_strerror(rte_errno));
        rte_free(t);
        return NULL;
    }
    maxid = rte_hash_max_key_id(t->h);
    t->nf = (uint32_t)maxid + 1;
    t->f = rte_zmalloc_socket("df_flows", sizeof(struct df_flow) * t->nf, 64, socket);
    t->used = rte_zmalloc_socket("df_flow_used", t->nf, 64, socket);
    if (t->f == NULL || t->used == NULL) {
        DF_ERRF(e, "out of memory for %u flows", t->nf);
        df_flow_free(t);
        return NULL;
    }
    return t;
}

void df_flow_free(struct df_flow_tbl *t)
{
    if (t == NULL)
        return;
    rte_hash_free(t->h);
    rte_free(t->f);
    rte_free(t->used);
    rte_free(t);
}

void df_flow_set_expire_cb(struct df_flow_tbl *t, df_flow_expire_fn fn, void *ctx)
{
    t->cb = fn;
    t->cb_ctx = ctx;
}

struct df_flow *df_flow_at(struct df_flow_tbl *t, int32_t idx) { return &t->f[idx]; }
uint32_t df_flow_count(const struct df_flow_tbl *t) { return t->count; }
uint32_t df_flow_capacity(const struct df_flow_tbl *t) { return t->nf; }

static void wheel_unlink(struct df_flow_tbl *t, uint32_t i)
{
    struct df_flow *f = &t->f[i];

    if (f->prev)
        t->f[f->prev - 1].next = f->next;
    else
        t->wheel[f->wslot_ts & WHEEL_MASK] = f->next;
    if (f->next)
        t->f[f->next - 1].prev = f->prev;
    f->prev = f->next = 0;
}

static void wheel_link(struct df_flow_tbl *t, uint32_t i, uint32_t ts)
{
    struct df_flow *f = &t->f[i];
    uint32_t *head = &t->wheel[ts & WHEEL_MASK];

    f->wslot_ts = ts;
    f->prev = 0;
    f->next = *head;
    if (*head)
        t->f[*head - 1].prev = i + 1;
    *head = i + 1;
}

void df_flow_lookup_bulk(struct df_flow_tbl *t, const struct df_fkey **keys, unsigned n,
                         int32_t *idx)
{
    rte_hash_lookup_bulk(t->h, (const void **)keys, n, idx);
    /* 每个报文都要访问表项的前 4 个缓存行，先全部预取，后面逐包处理时就不用等内存 */
    for (unsigned i = 0; i < n; i++)
        if (idx[i] >= 0) {
            const char *f = (const char *)&t->f[idx[i]];
            rte_prefetch0(f);
            rte_prefetch0(f + 64);
            rte_prefetch0(f + 128);
            rte_prefetch0(f + 192);
        }
}

int32_t df_flow_get_or_add(struct df_flow_tbl *t, const struct df_fkey *k, uint32_t now,
                           int *created)
{
    int32_t pos = rte_hash_lookup(t->h, k);
    struct df_flow *f;

    *created = 0;
    if (pos >= 0)
        return pos;
    pos = rte_hash_add_key(t->h, k);
    if (pos < 0)
        return -1;
    f = &t->f[pos];
    memset(f, 0, sizeof(*f));
    f->key = *k;
    f->first_ts = f->last_ts = f->export_ts = now;
    f->expire = now + 1;
    t->used[pos] = 1;
    t->count++;
    if (t->count == 1 || t->cur > now)
        t->cur = now;
    wheel_link(t, (uint32_t)pos, f->expire);
    *created = 1;
    return pos;
}

void df_flow_set_expire(struct df_flow_tbl *t, int32_t idx, uint32_t expire)
{
    struct df_flow *f = &t->f[idx];

    f->expire = expire;
    /* 不变式：wslot_ts <= expire。到期提前时才需要重新挂链 */
    if (expire < f->wslot_ts) {
        if (t->scan == (uint32_t)idx + 1)
            t->scan = f->next ? f->next : SCAN_END;
        wheel_unlink(t, (uint32_t)idx);
        wheel_link(t, (uint32_t)idx, expire < t->cur ? t->cur : expire);
    }
}

void df_flow_delete(struct df_flow_tbl *t, int32_t idx)
{
    struct df_flow *f = &t->f[idx];

    if (!t->used[idx])
        return;
    if (t->cb)
        t->cb(t, f, t->cb_ctx);
    if (t->scan == (uint32_t)idx + 1)
        t->scan = f->next ? f->next : SCAN_END;
    wheel_unlink(t, (uint32_t)idx);
    rte_hash_del_key(t->h, &f->key);
    t->used[idx] = 0;
    t->count--;
}

unsigned df_flow_age(struct df_flow_tbl *t, uint32_t now, unsigned budget)
{
    unsigned done = 0;

    if (t->count == 0) {
        t->cur = now;
        t->scan = 0;
        return 0;
    }
    while (done < budget && t->cur <= now) {
        uint32_t e = t->scan == 0 ? t->wheel[t->cur & WHEEL_MASK]
                   : t->scan == SCAN_END ? 0 : t->scan;
        struct df_flow *f;
        uint32_t i;

        if (e == 0) {               /* 本槽处理完 */
            t->scan = 0;
            if (t->cur == now)
                break;
            t->cur++;
            continue;
        }
        i = e - 1;
        f = &t->f[i];
        t->scan = f->next ? f->next : SCAN_END;
        done++;
        if (f->wslot_ts != t->cur)  /* 将来轮次的流（落后超过一圈时才会出现） */
            continue;
        wheel_unlink(t, i);
        if (f->expire <= t->cur) {
            if (t->cb)
                t->cb(t, f, t->cb_ctx);
            rte_hash_del_key(t->h, &f->key);
            t->used[i] = 0;
            t->count--;
        } else {
            wheel_link(t, i, f->expire);
        }
    }
    return done;
}

int df_flow_evict_one(struct df_flow_tbl *t, uint32_t now)
{
    (void)now;
    for (uint32_t s = 0; s < WHEEL_SIZE; s++) {
        uint32_t head = t->wheel[(t->cur + s) & WHEEL_MASK];
        if (head) {
            df_flow_delete(t, (int32_t)(head - 1));
            return 0;
        }
    }
    return -1;
}

int32_t df_flow_next(struct df_flow_tbl *t, int32_t from)
{
    for (uint32_t i = (uint32_t)(from + 1); i < t->nf; i++)
        if (t->used[i])
            return (int32_t)i;
    return -1;
}
