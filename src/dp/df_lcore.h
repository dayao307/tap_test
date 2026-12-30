/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * lcore 主循环。
 *
 * worker（run-to-completion）：收包、解析、匹配、流管理、输出都在本核完成。
 *   direct 模式：轮询每个输入口上下标等于 worker 下标的 RX 队列；
 *   dispatch 模式：从自己的输入 ring（a->wring[i]）取分发核解析好的报文。
 * 分发核（dispatch 模式）：轮询每个输入口上下标等于分发核下标的 RX 队列，解析后把结果写进
 *   mbuf 私有区，按匹配层 key 的对称 hash 选 worker，经 ring 送过去。
 */
#ifndef DF_LCORE_H
#define DF_LCORE_H

#include "common/df_util.h"

struct df_app;

/*
 * 用 rte_eal_remote_launch 启动所有 worker 和分发核。要求端口、worker、RCU、
 * dispatch 模式的 ring 都已创建。失败时置 a->stop 并等待已启动的 lcore 退出。
 */
int df_lcore_launch_all(struct df_app *a, struct df_err *e);

/* 等待所有 lcore 退出（调用前置 a->stop），然后释放分发 ring 里残留的报文 */
void df_lcore_wait_all(struct df_app *a);

#endif /* DF_LCORE_H */
