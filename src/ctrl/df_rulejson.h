/* SPDX-License-Identifier: BSD-3-Clause */
/* 规则、动作、封装模板的 JSON 格式（REST 接口和持久化日志共用）。 */
#ifndef DF_RULEJSON_H
#define DF_RULEJSON_H

#include "common/df_json.h"
#include "ctrl/df_store.h"

struct df_names {
    void *ctx;
    int (*port)(void *ctx, const char *name);
    int (*group)(void *ctx, const char *name);
    int (*encap)(void *ctx, unsigned user, const char *name);
    const char *(*port_name)(void *ctx, unsigned idx);
    const char *(*group_name)(void *ctx, unsigned idx);
    const char *(*encap_name)(void *ctx, unsigned user, unsigned id);
};

int df_rule_from_json(const struct df_jval *v, unsigned user, const struct df_names *nm,
                      struct df_rule_in *out, struct df_err *e);
int df_action_from_json(const struct df_jval *v, unsigned user, const struct df_names *nm,
                        struct df_action *a, struct df_err *e);
int df_encap_from_json(const struct df_jval *v, struct df_encap *en, struct df_err *e);

void df_rule_to_json(struct df_jw *w, const struct df_rule_in *r, unsigned user,
                     const struct df_names *nm);
void df_action_to_json(struct df_jw *w, const struct df_action *a, unsigned user,
                       const struct df_names *nm);

const char *df_rule_type_name(uint8_t type);
int df_rule_type_parse(const char *s);

#endif /* DF_RULEJSON_H */
