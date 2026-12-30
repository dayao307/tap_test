/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * REST 管理接口与配置持久化。
 *
 * 鉴权：请求头 "Authorization: Bearer <token>"。管理员 token 可访问全部接口；
 * 用户 token 只能访问 /api/v1/users/{自己}/...。{u} 可以是用户下标或名字。
 * 所有请求体和响应体都是 JSON；出错时返回 4xx/5xx 和 {"error": "..."}。
 *
 * GET    /api/v1/status                         系统状态（版本、运行时间、端口、worker 汇总、流数、各用户规则数）
 * GET    /api/v1/workers                        每个 worker 的计数
 * GET    /api/v1/users                          用户列表（管理员）
 * GET    /api/v1/users/{u}                      用户概况：各类规则数/上限、待提交数、启用状态、默认动作、封装模板
 * PUT    /api/v1/users/{u}/config               {"enabled":bool, "default_action":{动作}}
 * POST   /api/v1/users/{u}/rules[?commit=1]     规则对象、规则数组或 {"rules":[...]}；整批成功或整批失败 -> {"added":n}
 * GET    /api/v1/users/{u}/rules?type=&offset=&limit=   -> {"total":n, "rules":[...]}
 * GET    /api/v1/users/{u}/rules/{id}           规则 + "state" + "stats":{"pkts","bytes","last_hit"}
 * DELETE /api/v1/users/{u}/rules/{id}[?commit=1]
 * POST   /api/v1/users/{u}/rules/delete[?commit=1]       {"ids":[...]}
 * PUT    /api/v1/users/{u}/rules/{id}/prio      {"prio":n}
 * POST   /api/v1/users/{u}/prio                 {"items":[{"id":..,"prio":..}, ...]}
 * POST   /api/v1/users/{u}/commit               -> {"ok":true, "build_ms":..}
 * POST   /api/v1/users/{u}/rollback
 * GET    /api/v1/users/{u}/stats?ids=1,2,3 | ?top=N       命中统计
 * POST   /api/v1/users/{u}/stats/clear          {"ids":[...]}；不带 ids 清零全部
 * GET    /api/v1/users/{u}/dynamic?limit=N      动态规则（关键字命中后绑定的流）
 * DELETE /api/v1/users/{u}/dynamic[?rule=id]    清除动态规则
 * POST   /api/v1/users/{u}/encaps               {"name":..,"hex":..,"fields":[...]}（模板只能新建）
 * GET    /api/v1/users/{u}/encaps
 * POST   /api/v1/snapshot                       压缩持久化日志（管理员）
 *
 * 持久化：每个用户一个日志文件 <data_dir>/user<N>.journal，每行一个 JSON 操作，
 * 每个成功的修改请求追加并 fdatasync；启动时按顺序回放。
 */
#ifndef DF_API_H
#define DF_API_H

#include "ctrl/df_app.h"
#include "ctrl/df_http.h"
#include "ctrl/df_rulejson.h"

/* 打开日志、回放、开始监听。data_dir 为空时不持久化；mgmt_listen 为空时不监听 */
int  df_api_init(struct df_app *a, struct df_err *e);
/* 处理最多一个请求，返回 1 表示处理了请求 */
int  df_api_poll(struct df_app *a, int timeout_ms);
void df_api_close(struct df_app *a);

/* 直接处理一个请求（不经过套接字），测试用 */
void df_api_handle(struct df_app *a, const struct df_http_req *rq, struct df_http_resp *rs);

/* 规则 JSON 里端口、端口组、封装模板名字的解析 */
struct df_names df_app_names(struct df_app *a);

#endif /* DF_API_H */
