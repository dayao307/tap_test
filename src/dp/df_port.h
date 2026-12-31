/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * 网卡端口初始化：按 Intel E810（ice PMD）调优，也支持 net_null、net_ring 等虚拟设备。
 *
 * 队列规划：
 *   输入口 RX 队列数 = worker 数（direct 模式）或分发核数（dispatch 模式），所有输入口相同，
 *     配合对称 RSS key（0x6d5a）和统一的 RETA，同一会话的双向报文即使从不同输入口进来
 *     也落在同一个队列下标上，也就是同一个 worker / 分发核；
 *   每个端口 TX 队列数 = worker 数，worker i 独占 TX 队列 i（无锁）。
 *     输入口也建 TX 队列：worker 不检查目的端口是否为输出口，避免发往未配置的队列。
 */
#ifndef DF_PORT_H
#define DF_PORT_H

#include <stdint.h>

#include "common/df_util.h"

struct df_app;

/* cfg.ports[i].port_id 尚未解析 */
#define DF_PORT_NONE 0xffffu

/*
 * 解析、配置并启动所有端口。调用前要填好 a->nworkers、a->worker_lcore[]，
 * dispatch 模式下还有 a->ndisp、a->disp_lcore[]，以及轮询 lcore 所在 socket 的 a->pool[]。
 * 成功后填写 cfg.ports[i].port_id/socket 和 a->sh 的 nports、port_id、port_name、port_up。
 * 失败时已配置的端口由 df_port_close_all 清理。
 */
int df_port_init_all(struct df_app *a, struct df_err *e);

/* 端口（配置下标）实际配置的 RX 队列数；不支持 RSS 的设备退化为 1，纯输出口为 0 */
uint16_t df_port_nb_rxq(const struct df_app *a, unsigned idx);

/* 刷新 a->sh.port_up[]（不等待），链路状态变化时打日志 */
void df_port_link_update(struct df_app *a);

/* 打印各端口的硬件收发计数 */
void df_port_log_stats(const struct df_app *a);

/* 停止并关闭 df_port_init_all 解析过的所有端口 */
void df_port_close_all(struct df_app *a);

#endif /* DF_PORT_H */
