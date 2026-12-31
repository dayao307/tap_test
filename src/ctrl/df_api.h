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
 * PUT    /api/v1/users/{u}/rules[?commit=1]     批量原地修改（规则号和类型不变），整批成功或整批失败
 *                                               -> {"updated":n,"immediate":bool,"pending":n}
 * GET    /api/v1/users/{u}/rules?type=&offset=&limit=   -> {"total":n, "rules":[...]}
 * GET    /api/v1/users/{u}/rules/{id}           规则 + "state" + "stats":{"pkts","bytes","last_hit"}
 * PUT    /api/v1/users/{u}/rules/{id}[?commit=1]  原地修改一条（请求体是完整规则，"id" 可省略）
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
 * GET    /api/v1/users/{u}/export[?type=T]      全量导出（流式，chunked）：生效的规则、用户配置、封装模板，
 *                                               按行组织的一个 JSON 对象；导出期间控制线程被占用
 * POST   /api/v1/users/{u}/trace                报文命中测试，只看该用户（请求体同 /trace）
 * POST   /api/v1/trace                          报文命中测试（管理员，看所有用户）：{"packets":[pkt,...]} 或单个
 *                                               pkt，pkt 为 {"hex":"整帧"} 或结构化描述，最多 16 个、每个 9600 字节
 * GET    /api/v1/flows?sip=&dip=&sport=&dport=&proto=     查一条流（管理员），经 worker 命令队列，最多等 1 秒
 * GET    /api/v1/flows?top=N                    按字节数取所有 worker 的前 N 条流（N <= 100，管理员）
 * GET    /api/v1/system/netflow                 NetFlow 设置与状态（管理员）
 * PUT    /api/v1/system/netflow                 修改 NetFlow 设置（管理员），字段同配置文件 netflow 段，没给的不变
 * POST   /api/v1/snapshot                       压缩持久化日志（管理员）
 *
 * 持久化：每个用户一个日志文件 <data_dir>/user<N>.journal，系统级设置 <data_dir>/system.journal
 * （运行时修改的 netflow，启动时覆盖配置文件），每行一个 JSON 操作，每个成功的修改请求追加并
 * fdatasync；启动时按顺序回放。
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

/*
 * df_trace.c：报文命中测试。df_trace_init 创建探测 worker（id = a->nworkers）和它的 mbuf 池，
 * 放进 a->probe / a->probe_pool；df_trace_run 处理一个请求，user < 0 时输出所有用户，
 * 否则只输出该用户。返回 0 或 HTTP 状态码（e 为原因）。都只能在控制线程调用。
 */
int  df_trace_init(struct df_app *a, struct df_err *e);
void df_trace_close(struct df_app *a);
int  df_trace_run(struct df_app *a, int user, const struct df_jval *body, struct df_jw *out, struct df_err *e);

struct df_flow;
/*
 * 一条流的 JSON（流查询、trace 共用）：匹配层五元组（发起方在前）、时间（UNIX 毫秒）、两个方向的
 * 包数和字节数、TCP 标志和状态、每个用户缓存的精确/ACL 规则号、动态规则、HOST/SNI/URL 结果。
 * wi < 0 时不输出 worker；user < 0 时列出所有用户。只能在控制线程调用。
 */
void df_api_flow_json(struct df_jw *w, struct df_app *a, int wi, const struct df_flow *f, uint32_t now,
                      uint64_t unix_base_ms, int user);

#endif /* DF_API_H */
