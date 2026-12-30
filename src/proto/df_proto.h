/* SPDX-License-Identifier: BSD-3-Clause */
/* 应用层信息提取：HTTP 请求的 Host/URL，TLS ClientHello 的 SNI。 */
#ifndef DF_PROTO_H
#define DF_PROTO_H

#include <stdint.h>

#define DF_HOST_MAX 255
#define DF_URL_MAX  1024

enum df_px { DF_PX_NONE = 0, DF_PX_FOUND = 1, DF_PX_MORE = -1 };

struct df_http_info {
    uint16_t host_len;
    uint16_t url_len;
    char host[DF_HOST_MAX + 1];   /* 规范化：小写、去端口、去末尾点 */
    char url[DF_URL_MAX + 1];     /* host + 请求路径（含查询串） */
};

/*
 * 判断载荷开头是否为 HTTP 请求。
 * 返回 DF_PX_FOUND（已提取）、DF_PX_NONE（不是 HTTP 请求或没有 Host），
 * DF_PX_MORE（请求行或头部不完整，需要后续报文）。
 */
int df_http_parse(const uint8_t *p, uint32_t len, struct df_http_info *out);

/* 载荷开头是否像 HTTP 请求方法（用于决定是否继续等待） */
int df_http_is_method(const uint8_t *p, uint32_t len);

/*
 * 从 TLS 记录中提取 ClientHello 的 SNI。
 * DF_PX_MORE 时 *need 为完整记录需要的总字节数。
 */
int df_tls_sni(const uint8_t *p, uint32_t len, char *sni, uint16_t *sni_len, uint32_t *need);

/* 载荷开头是否为 TLS 握手记录 */
int df_tls_is_handshake(const uint8_t *p, uint32_t len);

/* 域名规范化：小写、去末尾点；原地修改，返回新长度 */
uint16_t df_host_normalize(char *s, uint16_t len);

#endif /* DF_PROTO_H */
