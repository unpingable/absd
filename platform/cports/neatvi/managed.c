#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "absd/runtime.h"
#include "vi.h"

static unsigned char keys[32];
static size_t key_offset, key_count;

static void terminal_failed(const char *action, int64_t status) {
    fprintf(stderr, "neatvi: managed terminal %s failed (%lld)\n",
            action, (long long)status);
    exit(1);
}

void managed_enter(void) {
    int64_t status = __absd_std_foreground_enter();
    if (status != 0) terminal_failed("enter", status);
}

void managed_restore(void) {
    int64_t status = __absd_std_foreground_restore();
    if (status != 0) terminal_failed("restore", status);
    key_offset = key_count = 0;
}

void managed_size(int *columns, int *rows) {
    uint32_t c, r;
    if (__absd_terminal_size(&c, &r) && c <= INT_MAX && r <= INT_MAX) {
        *columns = (int)c;
        *rows = (int)r;
    }
}

int managed_key(void) {
    if (key_offset == key_count) {
        int64_t count = __absd_std_foreground_read(keys, sizeof keys);
        if (count <= 0 || count > (int64_t)sizeof keys)
            terminal_failed("read", count);
        key_offset = 0;
        key_count = (size_t)count;
    }
    int key = keys[key_offset++];
    return key == '\r' ? '\n' : key;
}

/* Zero is ABSD's unknown file time. Keep exactly what a bounded, already
   opened document supplied so zero never authorizes overwriting other bytes. */
#define SAVE_LIMIT (1024 * 1024)
#define SAVE_ATTEMPTS 64

void managed_forget(struct managed_file *file) {
    if (file->contents)
        sbuf_free(file->contents);
    memset(file, 0, sizeof *file);
}

int managed_read(struct managed_file *file, struct lbuf *lb, int fd, int beg, int end) {
    struct stat attr;
    if (fstat(fd, &attr) != 0 || !S_ISREG(attr.st_mode) || attr.st_mtime != 0)
        return lbuf_rd(lb, fd, beg, end);
    file->unclocked = 1;
    file->attr = attr;
    if (attr.st_size < 0 || attr.st_size > SAVE_LIMIT)
        return lbuf_rd(lb, fd, beg, end);
    int result = lbuf_rd_capture(lb, fd, beg, end, &file->contents);
    if (file->contents && (sbuf_len(file->contents) != attr.st_size ||
            sbuf_len(file->contents) > SAVE_LIMIT)) {
        sbuf_free(file->contents);
        file->contents = NULL;
    }
    return result;
}

static int same_object(const struct stat *left, const struct stat *right) {
    return S_ISREG(right->st_mode) && left->st_dev == right->st_dev &&
        left->st_ino == right->st_ino;
}

static int same_metadata(const struct stat *left, const struct stat *right) {
    return same_object(left, right) && left->st_size == right->st_size &&
        left->st_mode == right->st_mode && left->st_mtime == right->st_mtime;
}

static int content_matches(const char *path, const struct stat *expected, struct sbuf *contents) {
    struct stat attr;
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    int matches = fstat(fd, &attr) == 0 && same_metadata(expected, &attr);
    size_t remaining = sbuf_len(contents);
    const char *at = sbuf_buf(contents);
    char chunk[4096];
    while (matches && remaining != 0) {
        size_t length = remaining < sizeof chunk ? remaining : sizeof chunk;
        ssize_t count = read(fd, chunk, length);
        if (count <= 0 || (size_t)count > length || memcmp(at, chunk, count) != 0) {
            matches = 0;
        } else {
            remaining -= count;
            at += count;
        }
    }
    if (matches)
        matches = read(fd, chunk, 1) == 0;
    if (close(fd) != 0)
        matches = 0;
    return matches && lstat(path, &attr) == 0 && same_metadata(expected, &attr);
}

static struct sbuf *save_contents(struct lbuf *lb, int beg, int end) {
    struct sbuf *contents = sbuf_make();
    for (int i = beg; i < end; i++) {
        char *line = lbuf_get(lb, i);
        size_t length = strlen(line);
        if (length > (size_t)(SAVE_LIMIT - sbuf_len(contents))) {
            sbuf_free(contents);
            return NULL;
        }
        sbuf_mem(contents, line, length);
    }
    return contents;
}

/* An in-place write (a new document, or a forced save) just put lines
   beg..end at path. On unclocked storage those bytes become the baseline
   that later saves compare against; without one, upstream's time check
   would read time zero as a file it had never written and refuse. */
void managed_adopt(struct managed_file *file, struct lbuf *lb, int beg, int end, const char *path) {
    struct stat attr;
    managed_forget(file);
    if (lstat(path, &attr) != 0 || !S_ISREG(attr.st_mode) || attr.st_mtime != 0)
        return;
    file->unclocked = 1;
    file->attr = attr;
    struct sbuf *written = save_contents(lb, beg, end);
    if (written && !content_matches(path, &attr, written)) {
        sbuf_free(written);
        written = NULL;
    }
    file->contents = written;
}

char *managed_save(struct managed_file *file, struct lbuf *lb, int beg, int end, const char *path) {
    if (!file->contents)
        return "write failed: file baseline unavailable";
    if (!(file->attr.st_mode & S_IWUSR))
        return "write failed: file is read-only";
    struct sbuf *next = save_contents(lb, beg, end);
    if (!next)
        return "write failed: saved file too large";

    const char *slash = strrchr(path, '/');
    size_t parent_len = slash ? (size_t)(slash + 1 - path) : 0;
    char *temporary = malloc(parent_len + sizeof ".neatvi-save-00");
    if (!temporary) {
        sbuf_free(next);
        return "write failed: cannot stage file";
    }
    memcpy(temporary, path, parent_len);
    int fd = -1;
    for (int i = 0; i < SAVE_ATTEMPTS; i++) {
        snprintf(temporary + parent_len, sizeof ".neatvi-save-00", ".neatvi-save-%02d", i);
        fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd >= 0 || errno != EEXIST)
            break;
    }
    char *error = "write failed: cannot stage file";
    if (fd >= 0) {
        struct stat created, installed, named;
        int identified = fstat(fd, &created) == 0;
        int ready = identified && lbuf_wr(lb, fd, beg, end) == 0 &&
            fchmod(fd, file->attr.st_mode & 0777) == 0 && fsync(fd) == 0 &&
            fstat(fd, &installed) == 0;
        if (close(fd) != 0)
            ready = 0;
        if (ready && same_object(&created, &installed) &&
                content_matches(temporary, &installed, next)) {
            /* Each client request is ordered, but another writer may act
               between this last observation and the atomic rename. */
            if (!content_matches(path, &file->attr, file->contents)) {
                error = "write failed: file changed";
            } else if (rename(temporary, path) != 0) {
                error = "write failed: cannot replace file";
            } else {
                sbuf_free(file->contents);
                file->contents = next;
                file->attr = installed;
                next = NULL;
                error = NULL;
            }
        }
        if (error && identified && lstat(temporary, &named) == 0 && same_object(&created, &named))
            unlink(temporary);
    }
    if (next)
        sbuf_free(next);
    free(temporary);
    return error;
}
