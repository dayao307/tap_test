/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * 控制面规则库：保存每个用户的规则规格，负责暂存、提交、编译和 RCU 发布。
 * 只在控制线程调用，不加锁。
 *
 * 生效方式：
 *   精确五元组：增删立即生效；
 *   其他类型：增删先暂存，提交（commit）时编译并整体替换；
 *   优先级：立即生效；带掩码规则的优先级变化会重编译该规则所在的 ACL 块（各块并行编译，
 *           调用返回前完成发布）。
 */
#ifndef DF_STORE_H
#define DF_STORE_H

#include <stddef.h>
#include <stdint.h>

#include "dp/df_dp.h"

struct df_store_limits {
    uint32_t exact4, exact6, mask, kw, host, url, sni, combo;
};

struct df_store_cfg {
    unsigned               nusers;
    struct df_store_limits lim;         /* 每个用户 */
    unsigned               nworkers;
    int                    kw_engine;
    size_t                 acl_max_size;
    uint32_t               acl_chunk;   /* 带掩码规则 ACL 分块的规则数，0 表示自动 */
    int                    socket;
};

struct df_rule_in {
    uint32_t         rule_id;
    uint32_t         prio;
    uint8_t          type;      /* DF_RT_* */
    struct df_action act;
    union {
        struct df_exact_spec x;
        struct df_mask_spec  m;
        struct df_kw_spec    kw;
        struct df_info_spec  info;
        struct df_combo_spec combo;
    } u;
};

/*
 * 规则状态。DF_RS_UPD 只出现在查询结果里：规则有一个暂存的新版本（等待提交），
 * 查询返回新版本；旧版本在提交前继续生效。
 */
enum df_rec_state { DF_RS_FREE = 0, DF_RS_LIVE, DF_RS_ADD, DF_RS_DEL, DF_RS_UPD };

struct df_store;

struct df_store *df_store_create(struct df_shared *sh, const struct df_store_cfg *c,
                                 struct df_err *e);
void df_store_free(struct df_store *s);

int df_store_add(struct df_store *s, unsigned u, const struct df_rule_in *r, struct df_err *e);
int df_store_del(struct df_store *s, unsigned u, uint32_t rule_id, struct df_err *e);
/*
 * 原地修改规则（rule_id 和类型不变）：
 *   精确规则：立即生效，无空窗（先登记新五元组再删旧五元组）；
 *   其他规则只改动作/优先级：立即生效；
 *   其他规则改了匹配条件：新版本暂存，提交时替换，提交前旧版本继续生效；回滚恢复旧版本。
 * *immediate 置 1 表示已经生效、不需要提交。命中统计在替换后累加到新版本。
 */
int df_store_replace(struct df_store *s, unsigned u, const struct df_rule_in *r, int *immediate,
                     struct df_err *e);
int df_store_prio(struct df_store *s, unsigned u, uint32_t rule_id, uint32_t prio,
                  struct df_err *e);
/* 批量改优先级：全部生效后只重编译一次 */
int df_store_prio_batch(struct df_store *s, unsigned u, const uint32_t *ids, const uint32_t *prios,
                        unsigned n, struct df_err *e);
int df_store_commit(struct df_store *s, unsigned u, struct df_err *e);
/* 撤销所有未提交的修改 */
int df_store_rollback(struct df_store *s, unsigned u);
uint32_t df_store_pending(const struct df_store *s, unsigned u);

int df_store_set_default(struct df_store *s, unsigned u, const struct df_action *a, struct df_err *e);
int df_store_set_enabled(struct df_store *s, unsigned u, int on);
/* 自定义封装模板，id 1..DF_MAX_ENCAPS；只能新建不能修改（数据面无锁读取） */
int df_store_add_encap(struct df_store *s, unsigned u, const char *name, const struct df_encap *en,
                       struct df_err *e);
int df_store_encap_id(const struct df_store *s, unsigned u, const char *name);
const char *df_store_encap_name(const struct df_store *s, unsigned u, unsigned id);

/* 查询 */
int df_store_get(const struct df_store *s, unsigned u, uint32_t rule_id, struct df_rule_in *out,
                 uint8_t *state);
/*
 * 遍历：*cursor 从 0 开始；返回 1 表示取到一条。
 * df_store_next：每个 rule_id 一条，返回最新定义（含暂存新增/修改，状态 ADD/UPD/DEL/LIVE）；
 * df_store_next_published：当前在数据面生效的版本（LIVE，以及等待删除/替换的旧版本，状态 DEL），
 * 不含暂存新增和暂存修改的新版本。导出、快照用它。
 */
int df_store_next(const struct df_store *s, unsigned u, uint32_t *cursor, uint8_t type,
                  struct df_rule_in *out, uint8_t *state);
int df_store_next_published(const struct df_store *s, unsigned u, uint32_t *cursor, uint8_t type,
                            struct df_rule_in *out, uint8_t *state);
uint32_t df_store_count(const struct df_store *s, unsigned u, uint8_t type);
uint32_t df_store_limit(const struct df_store *s, unsigned u, uint8_t type, uint8_t family);
uint32_t df_store_ridx(const struct df_store *s, unsigned u, uint32_t rule_id);
/* 规则下标槽位：空闲数（含等待宽限期回收的）和总数 */
uint32_t df_store_slots_free(const struct df_store *s, unsigned u);
uint32_t df_store_slots_total(const struct df_store *s, unsigned u);
uint64_t df_store_commits(const struct df_store *s);
uint64_t df_store_last_build_us(const struct df_store *s);

#endif /* DF_STORE_H */
