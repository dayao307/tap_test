/* SPDX-License-Identifier: BSD-3-Clause */
/* 自带的 JSON 解析与生成，不依赖第三方库。 */
#ifndef DF_JSON_H
#define DF_JSON_H

#include <stddef.h>
#include <stdint.h>

enum df_jtype { DF_JNULL = 0, DF_JFALSE, DF_JTRUE, DF_JNUM, DF_JSTR, DF_JARR, DF_JOBJ };

struct df_jval {
    uint8_t  type;
    uint8_t  is_int;      /* 数字是否为整数（且在 int64 范围内） */
    uint32_t n;           /* 数组/对象的子元素数；字符串长度 */
    const char *key;      /* 作为对象成员时的键 */
    union {
        double num;
        const char *str;  /* 以 NUL 结尾，内部可能含 \0（n 为真实长度） */
        struct df_jval *kids;
    } u;
    int64_t inum;
};

struct df_jdoc;

/* 解析 len 字节的 JSON 文本。失败返回 NULL，err 中给出位置和原因。 */
struct df_jdoc *df_json_parse(const char *text, size_t len, char *err, size_t errlen);
const struct df_jval *df_json_root(const struct df_jdoc *d);
void df_json_free(struct df_jdoc *d);

const struct df_jval *df_json_get(const struct df_jval *obj, const char *key);
const char *df_json_str(const struct df_jval *obj, const char *key, const char *def);
int64_t df_json_int(const struct df_jval *obj, const char *key, int64_t def);
int df_json_bool(const struct df_jval *obj, const char *key, int def);

/* JSON 生成器 */
struct df_jw {
    char    *buf;
    size_t   len, cap;
    int      depth;
    uint8_t  need_comma[64];
    int      oom;
};

void df_jw_init(struct df_jw *w);
void df_jw_free(struct df_jw *w);
void df_jw_obj(struct df_jw *w);       /* { */
void df_jw_obj_end(struct df_jw *w);   /* } */
void df_jw_arr(struct df_jw *w);       /* [ */
void df_jw_arr_end(struct df_jw *w);   /* ] */
void df_jw_key(struct df_jw *w, const char *k);
void df_jw_str(struct df_jw *w, const char *s);
void df_jw_strn(struct df_jw *w, const char *s, size_t n);
void df_jw_int(struct df_jw *w, int64_t v);
void df_jw_uint(struct df_jw *w, uint64_t v);
void df_jw_bool(struct df_jw *w, int v);
void df_jw_null(struct df_jw *w);
void df_jw_raw(struct df_jw *w, const char *s, size_t n); /* 原样插入一个值 */

/* 便捷函数：key + value */
static inline void df_jw_kstr(struct df_jw *w, const char *k, const char *v) { df_jw_key(w, k); df_jw_str(w, v); }
static inline void df_jw_kint(struct df_jw *w, const char *k, int64_t v) { df_jw_key(w, k); df_jw_int(w, v); }
static inline void df_jw_kuint(struct df_jw *w, const char *k, uint64_t v) { df_jw_key(w, k); df_jw_uint(w, v); }
static inline void df_jw_kbool(struct df_jw *w, const char *k, int v) { df_jw_key(w, k); df_jw_bool(w, v); }

#endif /* DF_JSON_H */
