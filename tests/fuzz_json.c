/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * libFuzzer 入口：df_json_parse 解析任意字节，再用 df_jw 序列化。
 * 不变式：序列化结果能重新解析，且再序列化一次结果不变；同时把解析结果当作
 * 规则、动作、封装模板喂给 df_rulejson（REST 请求体就是这样处理的）。
 */
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "common/df_json.h"
#include "ctrl/df_rulejson.h"

/* 返回最大嵌套层数 */
static int emit(struct df_jw *w, const struct df_jval *v, int depth)
{
    int maxd = depth;

    switch (v->type) {
    case DF_JNULL: df_jw_null(w); break;
    case DF_JFALSE: df_jw_bool(w, 0); break;
    case DF_JTRUE: df_jw_bool(w, 1); break;
    case DF_JNUM:
        if (v->is_int) {
            df_jw_int(w, v->inum);
        } else if (!isfinite(v->u.num)) {
            df_jw_null(w);
        } else if (v->u.num == 0) {
            df_jw_int(w, 0);              /* -0.0 与 0 同样输出 */
        } else {
            char b[40];
            int n = snprintf(b, sizeof(b), "%.17g", v->u.num);
            df_jw_raw(w, b, (size_t)n);
        }
        break;
    case DF_JSTR:
        if (memchr(v->u.str, '\0', v->n) == NULL) {
            df_jw_str(w, v->u.str);
        } else {
            df_jw_raw(w, "", 0);          /* df_jw_strn 不处理逗号，先补一个空值分隔 */
            df_jw_strn(w, v->u.str, v->n);
        }
        break;
    case DF_JARR:
    case DF_JOBJ:
        if (v->type == DF_JARR)
            df_jw_arr(w);
        else
            df_jw_obj(w);
        for (uint32_t i = 0; i < v->n; i++) {
            int d;
            if (v->type == DF_JOBJ) {
                if (v->u.kids[i].key == NULL)
                    __builtin_trap();
                df_jw_key(w, v->u.kids[i].key);
            }
            d = emit(w, &v->u.kids[i], depth + 1);
            if (d > maxd)
                maxd = d;
        }
        if (v->type == DF_JARR)
            df_jw_arr_end(w);
        else
            df_jw_obj_end(w);
        if (maxd < depth + 1)
            maxd = depth + 1;
        break;
    default:
        __builtin_trap();
    }
    return maxd;
}

static void check_accessors(const struct df_jval *root)
{
    if (root->type != DF_JOBJ)
        return;
    for (uint32_t i = 0; i < root->n; i++) {
        const struct df_jval *g = df_json_get(root, root->u.kids[i].key);
        /* 同名键取第一个 */
        if (g == NULL || strcmp(g->key, root->u.kids[i].key) != 0 || g > &root->u.kids[i])
            __builtin_trap();
    }
    (void)df_json_str(root, "type", NULL);
    (void)df_json_int(root, "id", -1);
    (void)df_json_bool(root, "bidir", 0);
}

static void rule_paths(const struct df_jval *root)
{
    struct df_rule_in r;
    struct df_action a;
    struct df_encap en;
    struct df_err e;
    struct df_jw w;

    if (df_rule_from_json(root, 0, NULL, &r, &e) == 0) {
        struct df_jdoc *d;
        df_jw_init(&w);
        df_rule_to_json(&w, &r, 0, NULL);
        if (!w.oom && (d = df_json_parse(w.buf, w.len, NULL, 0)) == NULL)
            __builtin_trap();
        else if (!w.oom)
            df_json_free(d);
        df_jw_free(&w);
    }
    if (df_action_from_json(root, 0, NULL, &a, &e) == 0) {
        df_jw_init(&w);
        df_action_to_json(&w, &a, 0, NULL);
        df_jw_free(&w);
    }
    if (df_encap_from_json(root, &en, &e) == 0 && (en.len == 0 || en.len > DF_ENCAP_MAX_LEN ||
                                                    en.nfields > DF_ENCAP_MAX_FIELDS))
        __builtin_trap();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char err[128];
    struct df_jdoc *d = df_json_parse((const char *)data, size, err, sizeof(err)), *d2;
    struct df_jw w1, w2;
    int depth;

    if (d == NULL) {
        if (memchr(err, '\0', sizeof(err)) == NULL || err[0] == '\0')
            __builtin_trap();
        return 0;
    }
    check_accessors(df_json_root(d));
    rule_paths(df_json_root(d));
    df_jw_init(&w1);
    depth = emit(&w1, df_json_root(d), 0);
    /* 生成器最多跟踪 63 层嵌套，更深的输出不保证合法 */
    if (!w1.oom && depth <= 62) {
        d2 = df_json_parse(w1.buf, w1.len, err, sizeof(err));
        if (d2 == NULL)
            __builtin_trap();
        df_jw_init(&w2);
        emit(&w2, df_json_root(d2), 0);
        if (!w2.oom && (w2.len != w1.len || memcmp(w1.buf, w2.buf, w1.len) != 0))
            __builtin_trap();
        df_jw_free(&w2);
        df_json_free(d2);
    }
    df_jw_free(&w1);
    df_json_free(d);
    return 0;
}
