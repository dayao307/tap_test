/* SPDX-License-Identifier: BSD-3-Clause */
/* 测试用 DPDK 环境：不用大页、不扫描 PCI */
#ifndef TEST_ENV_H
#define TEST_ENV_H

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include <rte_eal.h>

static inline int test_eal_init(const char *prog, const char *extra_vdev)
{
    char rt[128];
    const char *argv[16];
    int argc = 0;

    if (getenv("RUNTIME_DIRECTORY") == NULL) {
        snprintf(rt, sizeof(rt), "/dev/shm/df-test-%d", (int)getpid());
        mkdir(rt, 0700);
        setenv("RUNTIME_DIRECTORY", rt, 0);
    }
    argv[argc++] = prog;
    argv[argc++] = "--no-huge";
    argv[argc++] = "--no-pci";
    argv[argc++] = "--no-shconf";
    argv[argc++] = "-m";
    argv[argc++] = "3072";
    argv[argc++] = "--log-level=*:warning";
    argv[argc++] = "--no-telemetry";
    if (extra_vdev) {
        argv[argc++] = "--vdev";
        argv[argc++] = extra_vdev;
    }
    if (rte_eal_init(argc, (char **)argv) < 0) {
        fprintf(stderr, "rte_eal_init failed\n");
        return -1;
    }
    return 0;
}

#endif /* TEST_ENV_H */
