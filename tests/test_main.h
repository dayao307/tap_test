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

#define CHECK_STR(a, b)                                                    \
    do {                                                                   \
        const char *_a = (a), *_b = (b);                                   \
        t_checks++;                                                        \
        if (_a == NULL || _b == NULL || strcmp(_a, _b) != 0) {             \
            t_fail++;                                                      \
            fprintf(stderr, "  FAIL %s:%d: %s == %s (\"%s\" != \"%s\")\n", \
                    __FILE__, __LINE__, #a, #b, _a ? _a : "(null)", _b ? _b : "(null)"); \
        }                                                                  \
    } while (0)

struct t_case {
    const char *name;
    void (*fn)(void);
};

static inline int t_run(const struct t_case *tc, size_t n)
{
    int failed = 0;

    for (size_t i = 0; i < n; i++) {
        int before = t_fail;
        tc[i].fn();
        if (t_fail != before) {
            failed++;
            printf("[FAIL] %s\n", tc[i].name);
        } else {
            printf("[ OK ] %s\n", tc[i].name);
        }
        fflush(stdout);
    }
    printf("%d checks, %d failed, %d/%zu tests failed\n", t_checks, t_fail, failed, n);
    return t_fail ? 1 : 0;
}

#endif /* TEST_MAIN_H */
