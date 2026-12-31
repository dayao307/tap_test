/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * 配置持久化日志：每个用户一个文件 <data_dir>/user<N>.journal，系统级设置一个文件
 * <data_dir>/system.journal，每行一个 JSON 操作。
 * 追加后 fdatasync；压缩时写临时文件、fsync、rename 覆盖。只在控制线程使用，不加锁。
 * 本模块只管文件，行内容的格式由 df_api.c 负责。
 */
#ifndef DF_JOURNAL_H
#define DF_JOURNAL_H

#include <stddef.h>
#include <stdint.h>

#include "common/df_util.h"

struct df_journal;

/* 打开（不存在则创建）<dir>/user<user>.journal；文件末尾残缺的一行会先补上换行 */
struct df_journal *df_journal_open(const char *dir, unsigned user, struct df_err *e);
/* 同上，文件名为 <dir>/<name>.journal（系统级设置用 "system"）；name 不能含 '/' */
struct df_journal *df_journal_open_name(const char *dir, const char *name, struct df_err *e);
void df_journal_close(struct df_journal *j);
const char *df_journal_path(const struct df_journal *j);
uint64_t df_journal_size(const struct df_journal *j);

/* 追加 data[0..len)：一行或多行，必须以 '\n' 结尾。写完 fdatasync；失败时截回原长度 */
int df_journal_append(struct df_journal *j, const char *data, size_t len, struct df_err *e);

/* 回放回调：line 不含换行、不以 NUL 结尾；返回 <0 表示该行无效 */
typedef int (*df_journal_cb)(void *ctx, const char *line, size_t len, uint64_t lineno);

struct df_journal_stats {
    uint64_t lines;     /* 非空行数 */
    uint64_t bad;       /* 超长或回调返回 <0 的行 */
};

/* 从头逐行回放；单行超过 max_line 字节按损坏处理。读文件出错返回 -1 */
int df_journal_replay(struct df_journal *j, size_t max_line, df_journal_cb cb, void *ctx,
                      struct df_journal_stats *st, struct df_err *e);

/* 用 data（每行以 '\n' 结尾，可以为空）原子替换整个日志 */
int df_journal_rewrite(struct df_journal *j, const char *data, size_t len, struct df_err *e);

#endif /* DF_JOURNAL_H */
