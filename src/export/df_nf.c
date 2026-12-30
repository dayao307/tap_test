/* SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <rte_ring.h>
#include <rte_ring_elem.h>

#include "dp/df_worker.h"
#include "export/df_nf.h"

#define TMPL_V4 256
#define TMPL_V6 257

/* v9 / IPFIX 模板字段：{类型, 长度} */
static const uint16_t f_v4[][2] = {
    {8, 4}, {12, 4}, {7, 2}, {11, 2}, {4, 1}, {6, 1}, {10, 2}, {1, 8}, {2, 8},
};
static const uint16_t f_v6[][2] = {
    {27, 16}, {28, 16}, {7, 2}, {11, 2}, {4, 1}, {6, 1}, {10, 2}, {1, 8}, {2, 8},
};
/* 时间字段：v9 用 FIRST/LAST_SWITCHED（sysUptime 毫秒，4 字节），IPFIX 用 flowStart/EndMilliseconds（8 字节） */

void df_nf_enc_init(struct df_nf_enc *e, int version, uint32_t source_id, uint64_t now_ms)
{
    memset(e, 0, sizeof(*e));
    e->version = version;
    e->source_id = source_id;
    e->boot_ms = now_ms;
    e->tmpl_interval_ms = 60000;
    e->tmpl_every_pkts = 1000;
}

static size_t enc_v5(struct df_nf_enc *e, const struct df_flowrec *r, unsigned n, uint64_t now,
                     uint8_t *o, size_t cap, unsigned *used)
{
    unsigned cnt = 0, i;
    uint8_t *p;

    if (cap < 24 + 48)
        return 0;
    p = o + 24;
    for (i = 0; i < n && cnt < 30 && (size_t)(p - o) + 48 <= cap; i++) {
        uint32_t first = (uint32_t)(r[i].first_ms - e->boot_ms);
        uint32_t last = (uint32_t)(r[i].last_ms - e->boot_ms);
        if (r[i].family != DF_AF_V4)
            continue;
        memset(p, 0, 48);
        memcpy(p, r[i].sip, 4);
        memcpy(p + 4, r[i].dip, 4);
        df_wr16(p + 12, r[i].in_port);
        df_wr32(p + 16, (uint32_t)(r[i].pkts > 0xffffffffu ? 0xffffffffu : r[i].pkts));
        df_wr32(p + 20, (uint32_t)(r[i].bytes > 0xffffffffu ? 0xffffffffu : r[i].bytes));
        df_wr32(p + 24, r[i].first_ms > e->boot_ms ? first : 0);
        df_wr32(p + 28, r[i].last_ms > e->boot_ms ? last : 0);
        df_wr16(p + 32, r[i].sport);
        df_wr16(p + 34, r[i].dport);
        p[37] = r[i].tcp_flags;
        p[38] = r[i].proto;
        p += 48;
        cnt++;
    }
    *used = i;
    e->last_count = cnt;
    df_wr16(o, 5);
    df_wr16(o + 2, (uint16_t)cnt);
    df_wr32(o + 4, (uint32_t)(now - e->boot_ms));
    df_wr32(o + 8, (uint32_t)(now / 1000));
    df_wr32(o + 12, (uint32_t)((now % 1000) * 1000000));
    df_wr32(o + 16, e->seq);
    o[20] = 0;
    o[21] = 0;
    df_wr16(o + 22, 0);
    e->seq += cnt;
    return cnt ? 24 + (size_t)cnt * 48 : 0;
}

static size_t rec_len(int ipfix, int v6)
{
    size_t n = 0;
    const uint16_t (*f)[2] = v6 ? f_v6 : f_v4;
    for (unsigned i = 0; i < DF_ARRAY_SIZE(f_v4); i++)
        n += f[i][1];
    return n + (ipfix ? 16 : 8);
}

static uint8_t *put_template(uint8_t *p, int ipfix, uint16_t id, int v6)
{
    const uint16_t (*f)[2] = v6 ? f_v6 : f_v4;
    unsigned nf = DF_ARRAY_SIZE(f_v4);

    df_wr16(p, id);
    df_wr16(p + 2, (uint16_t)(nf + 2));
    p += 4;
    for (unsigned i = 0; i < nf; i++) {
        df_wr16(p, f[i][0]);
        df_wr16(p + 2, f[i][1]);
        p += 4;
    }
    if (ipfix) {
        df_wr16(p, 152); df_wr16(p + 2, 8);   /* flowStartMilliseconds */
        df_wr16(p + 4, 153); df_wr16(p + 6, 8);   /* flowEndMilliseconds */
    } else {
        df_wr16(p, 22); df_wr16(p + 2, 4);    /* FIRST_SWITCHED */
        df_wr16(p + 4, 21); df_wr16(p + 6, 4);    /* LAST_SWITCHED */
    }
    return p + 8;
}

static uint8_t *put_record(uint8_t *p, const struct df_flowrec *r, int ipfix, uint64_t boot)
{
    unsigned alen = r->family == DF_AF_V6 ? 16 : 4;

    memcpy(p, r->sip, alen);
    memcpy(p + alen, r->dip, alen);
    p += 2 * alen;
    df_wr16(p, r->sport);
    df_wr16(p + 2, r->dport);
    p[4] = r->proto;
    p[5] = r->tcp_flags;
    df_wr16(p + 6, r->in_port);
    df_wr64(p + 8, r->bytes);
    df_wr64(p + 16, r->pkts);
    p += 24;
    if (ipfix) {
        df_wr64(p, r->first_ms);
        df_wr64(p + 8, r->last_ms);
        return p + 16;
    }
    df_wr32(p, r->first_ms > boot ? (uint32_t)(r->first_ms - boot) : 0);
    df_wr32(p + 4, r->last_ms > boot ? (uint32_t)(r->last_ms - boot) : 0);
    return p + 8;
}

static size_t enc_v9_ipfix(struct df_nf_enc *e, const struct df_flowrec *r, unsigned n, uint64_t now,
                           uint8_t *o, size_t cap, unsigned *used)
{
    int ipfix = e->version == 10;
    size_t hdr = ipfix ? 16 : 20;
    uint8_t *p = o + hdr, *set = NULL;
    unsigned i = 0, nrec = 0, cur_v6 = 2;
    int send_tmpl = e->last_tmpl_ms == 0 || now - e->last_tmpl_ms >= e->tmpl_interval_ms ||
                    e->pkts_since_tmpl >= e->tmpl_every_pkts;
    uint16_t count = 0;

    if (cap < hdr + 200)
        return 0;
    if (send_tmpl) {
        uint8_t *ts = p;
        df_wr16(ts, ipfix ? 2 : 0);
        p += 4;
        p = put_template(p, ipfix, TMPL_V4, 0);
        p = put_template(p, ipfix, TMPL_V6, 1);
        df_wr16(ts + 2, (uint16_t)(p - ts));
        count += 2;
        e->last_tmpl_ms = now;
        e->pkts_since_tmpl = 0;
    }
    for (i = 0; i < n; i++) {
        unsigned v6 = r[i].family == DF_AF_V6;
        size_t need = rec_len(ipfix, (int)v6) + (v6 != cur_v6 ? 4 : 0) + 3;
        if ((size_t)(p - o) + need > cap)
            break;
        if (v6 != cur_v6) {
            if (set) {
                while ((p - set) % 4)
                    *p++ = 0;
                df_wr16(set + 2, (uint16_t)(p - set));
            }
            set = p;
            df_wr16(set, v6 ? TMPL_V6 : TMPL_V4);
            p += 4;
            cur_v6 = v6;
        }
        p = put_record(p, &r[i], ipfix, e->boot_ms);
        nrec++;
        count++;
    }
    if (set) {
        while ((p - set) % 4)
            *p++ = 0;
        df_wr16(set + 2, (uint16_t)(p - set));
    }
    *used = i;
    e->last_count = nrec;
    if (nrec == 0 && !send_tmpl)
        return 0;
    if (ipfix) {
        df_wr16(o, 10);
        df_wr16(o + 2, (uint16_t)(p - o));
        df_wr32(o + 4, (uint32_t)(now / 1000));
        df_wr32(o + 8, e->seq);
        df_wr32(o + 12, e->source_id);
        e->seq += nrec;
    } else {
        df_wr16(o, 9);
        df_wr16(o + 2, count);
        df_wr32(o + 4, (uint32_t)(now - e->boot_ms));
        df_wr32(o + 8, (uint32_t)(now / 1000));
        df_wr32(o + 12, e->seq++);
        df_wr32(o + 16, e->source_id);
    }
    e->pkts_since_tmpl++;
    return (size_t)(p - o);
}

size_t df_nf_encode(struct df_nf_enc *e, const struct df_flowrec *recs, unsigned n, uint64_t now_ms,
                    uint8_t *out, size_t cap, unsigned *used)
{
    *used = 0;
    if (cap > 65535)
        cap = 65535;   /* 报文头和集合的长度字段只有 16 位 */
    if (e->version == 5)
        return enc_v5(e, recs, n, now_ms, out, cap, used);
    return enc_v9_ipfix(e, recs, n, now_ms, out, cap, used);
}

/* ---------------- 导出线程 ---------------- */

struct df_nf_exporter {
    pthread_t          th;
    volatile int       stop;
    struct df_nf_enc   enc;
    struct df_worker **w;
    unsigned           nw;
    int                fd;
    unsigned           nc;
    struct sockaddr_in dst[DF_NF_MAX_COLLECTORS];
    uint64_t           records, packets, errors;
};

static uint64_t ms_now(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000 + (uint64_t)tv.tv_usec / 1000;
}

static void nf_send(struct df_nf_exporter *x, const uint8_t *b, size_t n)
{
    unsigned ok = 0;
    for (unsigned c = 0; c < x->nc; c++) {
        if (sendto(x->fd, b, n, 0, (const struct sockaddr *)&x->dst[c], sizeof(x->dst[c])) < 0)
            x->errors++;
        else
            ok++;
    }
    if (ok)
        x->packets++;
}

/* 把所有 worker ring 里的记录取出来编码发送，返回处理的记录数 */
static unsigned nf_drain(struct df_nf_exporter *x)
{
    struct df_flowrec recs[64];
    uint8_t pkt[1400];
    unsigned got = 0;

    for (unsigned i = 0; i < x->nw; i++) {
        struct rte_ring *r = df_worker_nf_ring(x->w[i]);
        unsigned n;
        if (r == NULL)
            continue;
        n = rte_ring_sc_dequeue_burst_elem(r, recs, sizeof(recs[0]), DF_ARRAY_SIZE(recs), NULL);
        got += n;
        for (unsigned off = 0; off < n;) {
            unsigned used = 0;
            size_t len = df_nf_encode(&x->enc, recs + off, n - off, ms_now(), pkt, sizeof(pkt), &used);
            if (len)
                nf_send(x, pkt, len);
            if (used == 0)
                break;
            x->records += x->enc.last_count;
            off += used;
        }
    }
    return got;
}

static void *nf_main(void *arg)
{
    struct df_nf_exporter *x = arg;
    uint8_t pkt[1400];

    while (!x->stop) {
        if (nf_drain(x) == 0) {
            /* 空闲时按需发送模板 */
            if (x->enc.version != 5 && ms_now() - x->enc.last_tmpl_ms >= x->enc.tmpl_interval_ms) {
                unsigned used;
                size_t len = df_nf_encode(&x->enc, NULL, 0, ms_now(), pkt, sizeof(pkt), &used);
                if (len)
                    nf_send(x, pkt, len);
            }
            usleep(1000);
        }
    }
    /* 退出前把 ring 里剩下的记录发完 */
    while (nf_drain(x) > 0)
        ;
    return NULL;
}

struct df_nf_exporter *df_nf_start(const struct df_nf_cfg *c, struct df_worker **workers,
                                   unsigned nworkers, struct df_err *e)
{
    struct df_nf_exporter *x = calloc(1, sizeof(*x));

    if (x == NULL) {
        DF_ERRF(e, "out of memory");
        return NULL;
    }
    if (c->version != 5 && c->version != 9 && c->version != 10) {
        DF_ERRF(e, "netflow version must be 5, 9 or 10 (IPFIX)");
        free(x);
        return NULL;
    }
    df_nf_enc_init(&x->enc, c->version, c->source_id, ms_now());
    if (c->tmpl_interval)
        x->enc.tmpl_interval_ms = c->tmpl_interval * 1000;
    x->w = workers;
    x->nw = nworkers;
    for (unsigned i = 0; i < c->ncollectors && i < DF_NF_MAX_COLLECTORS; i++) {
        char host[64];
        const char *colon = strrchr(c->collectors[i], ':');
        size_t hl = colon ? (size_t)(colon - c->collectors[i]) : 0;
        if (colon == NULL || hl == 0 || hl >= sizeof(host)) {
            DF_ERRF(e, "bad collector '%s' (want ip:port)", c->collectors[i]);
            free(x);
            return NULL;
        }
        memcpy(host, c->collectors[i], hl);
        host[hl] = '\0';
        x->dst[x->nc].sin_family = AF_INET;
        {
            char *end;
            unsigned long port = strtoul(colon + 1, &end, 10);
            if (colon[1] == '\0' || *end != '\0' || port == 0 || port > 65535) {
                DF_ERRF(e, "bad collector port in '%s'", c->collectors[i]);
                free(x);
                return NULL;
            }
            x->dst[x->nc].sin_port = htons((uint16_t)port);
        }
        if (inet_pton(AF_INET, host, &x->dst[x->nc].sin_addr) != 1) {
            DF_ERRF(e, "bad collector address '%s'", host);
            free(x);
            return NULL;
        }
        x->nc++;
    }
    x->fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (x->fd < 0) {
        DF_ERRF(e, "socket: %s", strerror(errno));
        free(x);
        return NULL;
    }
    if (pthread_create(&x->th, NULL, nf_main, x) != 0) {
        DF_ERRF(e, "pthread_create failed");
        close(x->fd);
        free(x);
        return NULL;
    }
    pthread_setname_np(x->th, "df-netflow");
    return x;
}

void df_nf_stop(struct df_nf_exporter *x)
{
    if (x == NULL)
        return;
    x->stop = 1;
    pthread_join(x->th, NULL);
    close(x->fd);
    free(x);
}

void df_nf_stats(const struct df_nf_exporter *x, uint64_t *records, uint64_t *packets, uint64_t *errors)
{
    *records = x ? x->records : 0;
    *packets = x ? x->packets : 0;
    *errors = x ? x->errors : 0;
}
