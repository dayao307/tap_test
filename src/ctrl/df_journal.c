/* SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ctrl/df_journal.h"

struct df_journal {
    int      fd;
    unsigned user;
    uint64_t size;          /* 已确认写入的长度；追加失败时截回这里 */
    char     dir[256];
    char     path[512];
    char     tmp[520];
};

static int write_all(int fd, const char *p, size_t n)
{
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (w == 0) {
            errno = EIO;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static int fsync_dir(const char *dir)
{
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int rc;

    if (fd < 0)
        return -1;
    rc = fsync(fd);
    close(fd);
    return rc;
}

static int open_file(struct df_journal *j, struct df_err *e)
{
    struct stat sb;
    char c;
    int fd = open(j->path, O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC, 0600);

    if (fd < 0) {
        DF_ERRF(e, "open %.200s: %s", j->path, strerror(errno));
        return -1;
    }
    if (fstat(fd, &sb) < 0 || !S_ISREG(sb.st_mode)) {
        DF_ERRF(e, "%.200s is not a regular file", j->path);
        close(fd);
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) < 0) {
        if (errno == EWOULDBLOCK) {
            DF_ERRF(e, "%.200s is locked by another process", j->path);
            close(fd);
            return -1;
        }
        DF_WARN("journal %s: flock: %s, continuing without lock", j->path, strerror(errno));
    }
    j->size = (uint64_t)sb.st_size;
    /* 上次崩溃留下的半行：补一个换行，回放时按损坏行跳过，之后的追加从新行开始 */
    if (sb.st_size > 0) {
        if (pread(fd, &c, 1, sb.st_size - 1) != 1) {
            DF_ERRF(e, "read %.200s: %s", j->path, strerror(errno));
            close(fd);
            return -1;
        }
        if (c != '\n') {
            DF_WARN("journal %s: last line is incomplete, it will be skipped", j->path);
            if (write_all(fd, "\n", 1) < 0 || fdatasync(fd) < 0) {
                DF_ERRF(e, "write %.200s: %s", j->path, strerror(errno));
                close(fd);
                return -1;
            }
            j->size++;
        }
    }
    j->fd = fd;
    return 0;
}

static struct df_journal *open_named(const char *dir, const char *name, unsigned user, struct df_err *e)
{
    struct df_journal *j;
    size_t dl = dir ? strlen(dir) : 0;
    int n;

    if (dl == 0 || dl >= sizeof(j->dir)) {
        DF_ERRF(e, "journal directory must be 1..%zu bytes", sizeof(j->dir) - 1);
        return NULL;
    }
    j = calloc(1, sizeof(*j));
    if (j == NULL) {
        DF_ERRF(e, "out of memory");
        return NULL;
    }
    j->fd = -1;
    j->user = user;
    memcpy(j->dir, dir, dl + 1);
    n = snprintf(j->path, sizeof(j->path), "%s/%s.journal", dir, name);
    if (n < 0 || (size_t)n >= sizeof(j->path)) {
        DF_ERRF(e, "journal path too long");
        free(j);
        return NULL;
    }
    snprintf(j->tmp, sizeof(j->tmp), "%s.tmp", j->path);
    if (open_file(j, e) < 0) {
        free(j);
        return NULL;
    }
    /* 新建的文件：目录项也要落盘 */
    if (fsync_dir(j->dir) < 0)
        DF_WARN("journal: fsync directory %s: %s", j->dir, strerror(errno));
    return j;
}

struct df_journal *df_journal_open(const char *dir, unsigned user, struct df_err *e)
{
    char name[32];

    snprintf(name, sizeof(name), "user%u", user);
    return open_named(dir, name, user, e);
}

struct df_journal *df_journal_open_name(const char *dir, const char *name, struct df_err *e)
{
    size_t nl = name ? strlen(name) : 0;

    if (nl == 0 || nl > 32 || strchr(name, '/') != NULL) {
        DF_ERRF(e, "bad journal name");
        return NULL;
    }
    return open_named(dir, name, 0, e);
}

void df_journal_close(struct df_journal *j)
{
    if (j == NULL)
        return;
    if (j->fd >= 0)
        close(j->fd);
    free(j);
}

const char *df_journal_path(const struct df_journal *j) { return j ? j->path : ""; }
uint64_t df_journal_size(const struct df_journal *j) { return j ? j->size : 0; }

int df_journal_append(struct df_journal *j, const char *data, size_t len, struct df_err *e)
{
    if (j == NULL || j->fd < 0) {
        DF_ERRF(e, "journal is not open");
        return -1;
    }
    if (len == 0)
        return 0;
    if (data == NULL || data[len - 1] != '\n') {
        DF_ERRF(e, "journal record must end with a newline");
        return -1;
    }
    if (write_all(j->fd, data, len) < 0 || fdatasync(j->fd) < 0) {
        int err = errno;
        /* 截掉写了一半的内容，文件里只保留完整的行 */
        if (ftruncate(j->fd, (off_t)j->size) < 0)
            DF_WARN("journal %s: truncate after failed write: %s", j->path, strerror(errno));
        DF_ERRF(e, "write %.200s: %s", j->path, strerror(err));
        return -1;
    }
    j->size += len;
    return 0;
}

static void one_line(const char *p, size_t n, uint64_t lineno, df_journal_cb cb, void *ctx,
                     struct df_journal_stats *st)
{
    size_t k = 0;

    while (k < n && (p[k] == ' ' || p[k] == '\t' || p[k] == '\r'))
        k++;
    if (k == n)
        return;                 /* 空行 */
    st->lines++;
    if (cb(ctx, p, n, lineno) < 0)
        st->bad++;
}

int df_journal_replay(struct df_journal *j, size_t max_line, df_journal_cb cb, void *ctx,
                      struct df_journal_stats *st, struct df_err *e)
{
    struct df_journal_stats lst = {0, 0};
    size_t cap = 64 * 1024, have = 0;
    uint64_t lineno = 0;
    off_t off = 0;
    int skipping = 0, rc = 0;
    char *buf;

    if (j == NULL || j->fd < 0 || cb == NULL) {
        DF_ERRF(e, "journal is not open");
        return -1;
    }
    if (max_line < 1024)
        max_line = 1024;
    if (cap > max_line)
        cap = max_line;
    buf = malloc(cap);
    if (buf == NULL) {
        DF_ERRF(e, "out of memory");
        return -1;
    }
    for (;;) {
        size_t end, start = 0;
        ssize_t r;

        if (have == cap) {
            if (cap >= max_line) {
                /* 超长行：丢弃到下一个换行 */
                skipping = 1;
                have = 0;
            } else {
                size_t nc = cap > max_line / 2 ? max_line : cap * 2;
                char *nb = realloc(buf, nc);
                if (nb == NULL) {
                    DF_ERRF(e, "out of memory reading %.200s", j->path);
                    rc = -1;
                    break;
                }
                buf = nb;
                cap = nc;
            }
        }
        r = pread(j->fd, buf + have, cap - have, off);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            DF_ERRF(e, "read %.200s: %s", j->path, strerror(errno));
            rc = -1;
            break;
        }
        if (r == 0)
            break;
        off += r;
        end = have + (size_t)r;
        for (size_t i = have; i < end; i++) {
            if (buf[i] != '\n')
                continue;
            lineno++;
            if (skipping) {
                skipping = 0;
                lst.lines++;
                lst.bad++;
                DF_WARN("journal %s:%llu: line longer than %zu bytes, skipped", j->path,
                        (unsigned long long)lineno, max_line);
            } else {
                one_line(buf + start, i - start, lineno, cb, ctx, &lst);
            }
            start = i + 1;
        }
        if (skipping) {
            have = 0;
        } else {
            have = end - start;
            if (start && have)
                memmove(buf, buf + start, have);
        }
    }
    if (rc == 0) {
        /* 最后一行没有换行（open 时会补上，这里只是防御） */
        if (skipping) {
            lst.lines++;
            lst.bad++;
            DF_WARN("journal %s:%llu: line longer than %zu bytes, skipped", j->path,
                    (unsigned long long)lineno + 1, max_line);
        } else if (have) {
            one_line(buf, have, lineno + 1, cb, ctx, &lst);
        }
    }
    free(buf);
    if (st)
        *st = lst;
    return rc;
}

int df_journal_rewrite(struct df_journal *j, const char *data, size_t len, struct df_err *e)
{
    int fd, old;

    if (j == NULL) {
        DF_ERRF(e, "journal is not open");
        return -1;
    }
    if (len && (data == NULL || data[len - 1] != '\n')) {
        DF_ERRF(e, "journal content must end with a newline");
        return -1;
    }
    fd = open(j->tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        DF_ERRF(e, "open %.200s: %s", j->tmp, strerror(errno));
        return -1;
    }
    if (write_all(fd, data, len) < 0 || fsync(fd) < 0) {
        DF_ERRF(e, "write %.200s: %s", j->tmp, strerror(errno));
        close(fd);
        unlink(j->tmp);
        return -1;
    }
    if (close(fd) < 0) {
        DF_ERRF(e, "close %.200s: %s", j->tmp, strerror(errno));
        unlink(j->tmp);
        return -1;
    }
    if (rename(j->tmp, j->path) < 0) {
        DF_ERRF(e, "rename %.200s: %s", j->tmp, strerror(errno));
        unlink(j->tmp);
        return -1;
    }
    if (fsync_dir(j->dir) < 0)
        DF_WARN("journal: fsync directory %s: %s", j->dir, strerror(errno));
    /* 旧描述符指向被替换掉的文件，换成新文件 */
    old = j->fd;
    j->fd = -1;
    if (open_file(j, e) < 0) {
        if (old >= 0)
            close(old);
        return -1;
    }
    if (old >= 0)
        close(old);
    return 0;
}
