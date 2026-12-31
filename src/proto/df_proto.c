/* SPDX-License-Identifier: BSD-3-Clause */
#include <string.h>

#include "common/df_util.h"
#include "proto/df_proto.h"

static const struct { const char *s; uint8_t n; } http_methods[] = {
    {"GET ", 4}, {"POST ", 5}, {"HEAD ", 5}, {"PUT ", 4}, {"DELETE ", 7},
    {"OPTIONS ", 8}, {"CONNECT ", 8}, {"PATCH ", 6}, {"TRACE ", 6},
};

int df_http_is_method(const uint8_t *p, uint32_t len)
{
    for (unsigned i = 0; i < DF_ARRAY_SIZE(http_methods); i++) {
        uint32_t n = http_methods[i].n;
        uint32_t c = len < n ? len : n;
        if (c > 0 && memcmp(p, http_methods[i].s, c) == 0)
            return (int)n;   /* len 不足时也认为可能是 HTTP（需要更多数据） */
    }
    return 0;
}

static char lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

uint16_t df_host_normalize(char *s, uint16_t len)
{
    for (uint16_t i = 0; i < len; i++)
        s[i] = lower(s[i]);
    while (len > 0 && s[len - 1] == '.')
        len--;
    s[len] = '\0';
    return len;
}

/* 去掉 host:port 的端口；IPv6 字面量 [::1]:80 保留方括号 */
static uint32_t host_strip_port(const char *h, uint32_t n)
{
    if (n > 0 && h[0] == '[') {
        for (uint32_t i = 1; i < n; i++)
            if (h[i] == ']')
                return i + 1;
        return n;
    }
    for (uint32_t i = 0; i < n; i++)
        if (h[i] == ':')
            return i;
    return n;
}

static void set_host(struct df_http_info *o, const char *h, uint32_t n)
{
    n = host_strip_port(h, n);
    if (n > DF_HOST_MAX)
        n = DF_HOST_MAX;
    memcpy(o->host, h, n);
    o->host_len = df_host_normalize(o->host, (uint16_t)n);
}

static int ieq_prefix(const uint8_t *p, uint32_t len, const char *lit)
{
    uint32_t n = (uint32_t)strlen(lit);
    if (len < n)
        return 0;
    for (uint32_t i = 0; i < n; i++)
        if (lower((char)p[i]) != lit[i])
            return 0;
    return 1;
}

int df_http_parse(const uint8_t *p, uint32_t len, struct df_http_info *o)
{
    uint32_t mlen = (uint32_t)df_http_is_method(p, len);
    uint32_t i, tstart, tend, line_end, path_off = 0;
    int have_host = 0, hdr_done = 0;

    o->host_len = o->url_len = 0;
    o->host[0] = o->url[0] = '\0';
    if (mlen == 0)
        return DF_PX_NONE;
    if (len < mlen)
        return DF_PX_MORE;

    /* 请求行：METHOD SP target SP HTTP/x.y CRLF */
    tstart = mlen;
    for (i = tstart; i < len && p[i] != ' ' && p[i] != '\r' && p[i] != '\n'; i++)
        ;
    if (i >= len)
        return DF_PX_MORE;
    tend = i;
    if (p[i] != ' ' || tend == tstart)
        return DF_PX_NONE;
    for (; i < len && p[i] != '\n'; i++)
        ;
    if (i >= len)
        return DF_PX_MORE;
    line_end = i + 1;
    if (!ieq_prefix(p + tend + 1, len - tend - 1, "http/"))
        return DF_PX_NONE;

    /* 绝对形式 http://host/path */
    if (ieq_prefix(p + tstart, tend - tstart, "http://") ||
        ieq_prefix(p + tstart, tend - tstart, "https://")) {
        uint32_t hs = tstart + (p[tstart + 4] == ':' ? 7 : 8), he = hs;
        while (he < tend && p[he] != '/')
            he++;
        set_host(o, (const char *)p + hs, he - hs);
        have_host = o->host_len > 0;
        path_off = he;
    } else {
        path_off = tstart;
    }

    /* 头部：查找 Host */
    for (i = line_end; i < len && !have_host;) {
        uint32_t ls = i, le;

        while (i < len && p[i] != '\n')
            i++;
        if (i >= len)
            break;   /* 最后一行不完整 */
        le = i;
        i++;
        if (le > ls && p[le - 1] == '\r')
            le--;
        if (le == ls) {
            hdr_done = 1;   /* 空行：头部结束 */
            break;
        }
        if (ieq_prefix(p + ls, le - ls, "host:")) {
            uint32_t vs = ls + 5, ve = le;
            while (vs < ve && (p[vs] == ' ' || p[vs] == '\t'))
                vs++;
            while (ve > vs && (p[ve - 1] == ' ' || p[ve - 1] == '\t'))
                ve--;
            set_host(o, (const char *)p + vs, ve - vs);
            have_host = o->host_len > 0;
        }
    }
    if (!have_host)
        return hdr_done ? DF_PX_NONE : DF_PX_MORE;   /* 头部没收全则等待后续报文 */

    /* URL = host + path */
    {
        uint32_t plen = tend > path_off ? tend - path_off : 0;
        uint32_t n = o->host_len;

        memcpy(o->url, o->host, n);
        if (plen == 0) {
            o->url[n++] = '/';
        } else {
            if (plen > DF_URL_MAX - n)
                plen = DF_URL_MAX - n;
            memcpy(o->url + n, p + path_off, plen);
            n += plen;
        }
        o->url[n] = '\0';
        o->url_len = (uint16_t)n;
    }
    return DF_PX_FOUND;
}

int df_tls_is_handshake(const uint8_t *p, uint32_t len)
{
    if (len < 1 || p[0] != 0x16)
        return 0;
    if (len >= 2 && p[1] != 0x03)
        return 0;
    if (len >= 6 && p[5] != 0x01)   /* ClientHello */
        return 0;
    return 1;
}

int df_tls_sni(const uint8_t *p, uint32_t len, char *sni, uint16_t *sni_len, uint32_t *need)
{
    uint32_t rlen, hlen, off, end, n;

    *sni_len = 0;
    *need = 0;
    if (!df_tls_is_handshake(p, len))
        return DF_PX_NONE;
    if (len < 5) {
        *need = 5;
        return DF_PX_MORE;
    }
    rlen = df_rd16(p + 3);
    if (rlen < 4 || rlen > 16384 + 2048)
        return DF_PX_NONE;
    if (len < 5 + rlen) {
        *need = 5 + rlen;
        return DF_PX_MORE;
    }
    if (p[5] != 0x01)
        return DF_PX_NONE;
    hlen = ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 8) | p[8];
    end = 9 + hlen;
    if (end > 5 + rlen)
        return DF_PX_NONE;   /* 握手消息跨多个 TLS 记录：不支持 */

    off = 9 + 2 + 32;                       /* 版本 + random */
    if (off + 1 > end)
        return DF_PX_NONE;
    off += 1 + p[off];                      /* session id */
    if (off + 2 > end)
        return DF_PX_NONE;
    off += 2 + df_rd16(p + off);            /* cipher suites */
    if (off + 1 > end)
        return DF_PX_NONE;
    off += 1 + p[off];                      /* compression */
    if (off + 2 > end)
        return DF_PX_NONE;
    n = df_rd16(p + off);                   /* extensions 总长 */
    off += 2;
    if (off + n < end)
        end = off + n;
    while (off + 4 <= end) {
        uint16_t etype = df_rd16(p + off), elen = df_rd16(p + off + 2);
        uint32_t eo = off + 4;

        if (eo + elen > end)
            return DF_PX_NONE;
        if (etype == 0 && elen >= 5) {      /* server_name */
            uint32_t le = eo + 2 + df_rd16(p + eo);
            uint32_t q = eo + 2;
            if (le > eo + elen)
                return DF_PX_NONE;
            while (q + 3 <= le) {
                uint8_t ntype = p[q];
                uint16_t nlen = df_rd16(p + q + 1);
                if (q + 3 + nlen > le)
                    return DF_PX_NONE;
                if (ntype == 0 && nlen > 0) {
                    if (nlen > DF_HOST_MAX)
                        nlen = DF_HOST_MAX;
                    memcpy(sni, p + q + 3, nlen);
                    *sni_len = df_host_normalize(sni, nlen);
                    return *sni_len ? DF_PX_FOUND : DF_PX_NONE;
                }
                q += 3 + nlen;
            }
            return DF_PX_NONE;
        }
        off = eo + elen;
    }
    return DF_PX_NONE;
}
