/* SPDX-License-Identifier: BSD-3-Clause */
/* 极简单元测试框架 */
#ifndef TEST_MAIN_H
#define TEST_MAIN_H

#include <stdio.h>

extern int t_fail;
extern int t_checks;

#define CHECK(cond)                                                        \
    do {                                                                   \
        t_checks++;                                                        \
        if (!(cond)) {                                                     \
            t_fail++;                                                      \
            fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                  \
    } while (0)

#define CHECK_EQ(a, b)                                                     \
    do {                                                                   \
        long long _a = (long long)(a), _b = (long long)(b);                \
        t_checks++;                                                        \
        if (_a != _b) {                                                    \
            t_fail++;                                                      \
            fprintf(stderr, "  FAIL %s:%d: %s == %s (%lld != %lld)\n",     \
                    __FILE__, __LINE__, #a, #b, _a, _b);                   \
        }                                                                  \
    } while (0)

#endif /* TEST_MAIN_H */
