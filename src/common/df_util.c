/* SPDX-License-Identifier: BSD-3-Clause */
#include <stdarg.h>
#include <stdio.h>
#include <time.h>

#include "common/df_util.h"

int df_log_level = DF_LOG_INFO;

void df_log(int level, const char *fmt, ...)
{
    static const char *const names[] = {"ERR", "WARN", "INFO", "DEBUG"};
    char ts[32];
    struct timespec now;
    struct tm tm;
    va_list ap;

    if (level > df_log_level)
        return;
    clock_gettime(CLOCK_REALTIME, &now);
    localtime_r(&now.tv_sec, &tm);
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm);
    fprintf(stderr, "%s.%03ld %-5s ", ts, now.tv_nsec / 1000000, names[level & 3]);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}
