/* SPDX-License-Identifier: BSD-3-Clause */
/* 规则模型：控制面与数据面共用的规则、动作、元数据定义。 */
#ifndef DF_RULE_H
#define DF_RULE_H

#include <stdint.h>

#include "common/df_types.h"
#include "common/df_util.h"
#include "parse/df_parse.h"

#ifndef DF_MAX_USER
#define DF_MAX_USER 4
#endif

/*
 * 规则内部下标 ridx：高 4 位为用户号，低 28 位为用户内下标（从 1 开始）。
 * ridx 的低 28 位为 0 表示"无规则"。
 */
#define DF_RIDX_SHIFT 28
#define DF_RIDX_MASK  0x0fffffffu
static inline uint32_t df_ridx(unsigned user, uint32_t local) { return ((uint32_t)user << DF_RIDX_SHIFT) | local; }
static inline unsigned df_ridx_user(uint32_t r) { return r >> DF_RIDX_SHIFT; }
static inline uint32_t df_ridx_local(uint32_t r) { return r & DF_RIDX_MASK; }
static inline int df_ridx_valid(uint32_t r) { return (r & DF_RIDX_MASK) != 0; }

#define DF_PRIO_MAX  0x1FFFFFFEu   /* 用户优先级 0..DF_PRIO_MAX，越小越优先 */
#define DF_PRIO_NONE 0xFFFFFFFFu

enum df_rule_type {
    DF_RT_NONE = 0,
    DF_RT_EXACT,     /* 精确五元组（IPv4/IPv6） */
    DF_RT_MASK,      /* 带掩码五元组与报文特征（ACL） */
    DF_RT_KW,        /* 关键字 */
    DF_RT_HOST,
    DF_RT_URL,
    DF_RT_SNI,
    DF_RT_COMBO,     /* 多类型组合 */
    DF_RT_ATOM,      /* 内部：组合规则的条件原子，不单独产生动作 */
    DF_RT_NTYPES
};

/* df_rule_meta.flags */
#define DF_RMF_ACTIVE 0x01

struct df_rule_meta {
    uint32_t prio;       /* DF_PRIO_NONE 表示无效 */
    uint32_t rule_id;    /* 用户可见规则号 */
    uint16_t action;     /* 用户动作表下标 */
    uint16_t inc;        /* 化身号：下标复用时递增，用于识别动态绑定是否过期 */
    uint8_t  type;
    uint8_t  flags;
    uint16_t atom_type;  /* DF_RT_ATOM 时：原子的条件类型 */
};

/* ---------------- 动作 ---------------- */

enum df_verdict { DF_V_DROP = 0, DF_V_FWD = 1 };

#define DF_STRIP_VLAN   0x01
#define DF_STRIP_MPLS   0x02
#define DF_STRIP_TUNNEL 0x04   /* GRE / VXLAN / IP-in-IP */

#define DF_HDRONLY_NONE 0
#define DF_HDRONLY_L3   1      /* 保留到匹配层 L3 头末尾 */
#define DF_HDRONLY_L4   2      /* 保留到匹配层 L4 头末尾 */

/* df_action.flags */
#define DF_AF_DROP_TCP_NOPAYLOAD 0x01
#define DF_AF_SESS_DMAC          0x02
#define DF_AF_FIX_LEN            0x04   /* 截断后改写 IP/UDP 长度字段 */
#define DF_AF_BIND_DYN           0x08   /* 关键字命中后绑定动态五元组规则 */
#define DF_AF_SAMPLE_FLOW        0x10   /* 按流采样，否则按包采样 */

enum df_mark { DF_MARK_NONE = 0, DF_MARK_SMAC, DF_MARK_VLAN };

struct df_action {
    uint8_t  verdict;
    uint8_t  out_is_group;
    uint16_t out;          /* 端口号或端口组号 */
    uint16_t trunc;        /* 截断长度，0 表示不截断 */
    uint8_t  hdr_only;
    uint8_t  strip;
    uint32_t sample;       /* 1/N 采样，0 或 1 表示全部 */
    uint8_t  flags;
    uint8_t  mark;
    uint8_t  first_n;      /* 只输出每条流的前 N 个报文，0 表示不限 */
    uint8_t  pad;
    uint16_t encap;        /* 自定义封装模板号（从 1 开始），0 表示无 */
    uint16_t dyn_timeout;  /* 动态规则老化时间（秒） */
};

#define DF_MAX_ACTIONS 4096          /* 每用户不同动作的上限（自动去重） */

/* ---------------- 自定义封装模板 ---------------- */

enum df_encap_field {
    DF_EF_DEV = 1, DF_EF_SLOT, DF_EF_IN_PORT, DF_EF_RULE_ID, DF_EF_USER,
    DF_EF_ORIG_LEN, DF_EF_TS_SEC, DF_EF_SESS_HASH,
    DF_EF_LEN_FROM,    /* 写入 (封装后总长 - arg)，用于外层 IP/UDP 长度 */
    DF_EF_IPV4_CSUM,   /* 计算 arg 偏移处 IPv4 头的校验和 */
};

#define DF_ENCAP_MAX_LEN    96
#define DF_ENCAP_MAX_FIELDS 16
#define DF_MAX_ENCAPS       64

struct df_encap {
    uint8_t  len;
    uint8_t  nfields;
    uint8_t  bytes[DF_ENCAP_MAX_LEN];
    struct {
        uint8_t  off;
        uint8_t  width;    /* 1、2、4 */
        uint8_t  field;
        uint8_t  arg;
    } f[DF_ENCAP_MAX_FIELDS];
};

/* ---------------- 规则规格 ---------------- */

/* 精确五元组：端口主机序，IP 网络序原样 */
struct df_exact_spec {
    uint8_t  family;     /* DF_AF_V4 / DF_AF_V6 */
    uint8_t  proto;
    uint8_t  bidir;
    uint8_t  pad;
    uint16_t sport, dport;
    uint8_t  sip[16], dip[16];
};

/* 带掩码五元组 + 报文特征 */
struct df_mask_spec {
    uint8_t  family;           /* 0 = 不限（规则里没有 IP 地址条件） */
    uint8_t  proto, proto_mask;
    uint8_t  wide;             /* 含二层、载荷长度或 TCP 标志条件 */
    uint8_t  sip[16], sip_mask[16];
    uint8_t  dip[16], dip_mask[16];
    uint16_t sport_lo, sport_hi;
    uint16_t dport_lo, dport_hi;
    uint8_t  smac[6], smac_mask[6];
    uint8_t  dmac[6], dmac_mask[6];
    uint16_t vlan_lo, vlan_hi;       /* 最外层 VLAN ID；不带 VLAN 的报文按 0 处理 */
    uint16_t etype, etype_mask;      /* 去掉 VLAN 后的以太类型 */
    uint16_t plen_lo, plen_hi;       /* 匹配层载荷长度 */
    uint8_t  tcpf, tcpf_mask;
    uint8_t  bidir;
    uint8_t  pad;
};

enum df_kw_base { DF_KB_L2 = 0, DF_KB_L3, DF_KB_L4, DF_KB_PAYLOAD, DF_KB_N };
enum df_kw_mode { DF_KM_FIXED = 0, DF_KM_WINDOW, DF_KM_ANY };

#define DF_KW_MAX_LEN 128

struct df_kw_spec {
    uint8_t  base;
    uint8_t  mode;
    uint16_t len;
    uint16_t off_lo, off_hi;   /* 匹配起点相对基准的偏移区间 */
    uint8_t  has_filter;
    uint8_t  pad;
    uint8_t  value[DF_KW_MAX_LEN];
    uint8_t  mask[DF_KW_MAX_LEN];
    struct df_mask_spec filter;   /* 可选：五元组过滤条件（FR-RULE-16） */
};

enum df_info_match {
    DF_IM_EXACT = 0,
    DF_IM_SUFFIX,   /* HOST/SNI：*.a.com 匹配任意层级子域名，不含 a.com 本身 */
    DF_IM_PREFIX,   /* URL */
    DF_IM_SUBSTR,   /* URL */
};

#define DF_INFO_MAX_LEN 1024

struct df_info_spec {
    uint8_t  match;
    uint8_t  pad;
    uint16_t len;
    char     pat[DF_INFO_MAX_LEN + 1];   /* HOST/SNI 已规范化：小写，去掉 "*." 前缀 */
};

#define DF_COMBO_MAX_COND   8   /* 每条组合规则的条件总数 */
#define DF_COMBO_MAX_CLAUSE 4   /* "或"分支数：任一分支的全部条件成立即命中 */

enum df_cond_type { DF_CT_MASK = 1, DF_CT_KW, DF_CT_HOST, DF_CT_SNI, DF_CT_URL };

struct df_cond {
    uint8_t type;
    uint8_t neg;
    uint8_t clause;    /* 所属"或"分支 0..DF_COMBO_MAX_CLAUSE-1 */
    uint8_t pad;
    uint32_t atom;     /* KW/HOST/SNI/URL：原子 ridx（由控制面分配） */
    union {
        struct df_mask_spec m;
        struct df_kw_spec   kw;
        struct df_info_spec info;
    } u;
};

struct df_combo_spec {
    uint8_t ncond;
    struct df_cond cond[DF_COMBO_MAX_COND];
};

/* 通用的带掩码条件检查（组合规则直接调用；也作为 ACL 结果的参考实现） */
int df_mask_match(const struct df_mask_spec *r, const struct df_pkt_meta *m,
                  int inner, const uint8_t *pkt);

/* 匹配层（全局内层/外层配置）上的 key、载荷、TCP 标志 */
const struct df_key5 *df_match_key(const struct df_pkt_meta *m, int inner);
void df_match_payload(const struct df_pkt_meta *m, int inner, uint16_t *off, uint16_t *len);
uint8_t df_match_tcpf(const struct df_pkt_meta *m, int inner);
uint16_t df_match_l3_off(const struct df_pkt_meta *m, int inner);   /* 无 L3 时返回 UINT16_MAX */
uint16_t df_match_l4_off(const struct df_pkt_meta *m, int inner);   /* 无 L4 时返回 UINT16_MAX */

#endif /* DF_RULE_H */
