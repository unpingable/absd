#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "mock_posix.h"
#include "mock_runtime.h"

char *absd_posix_mkdtemp(char *);
int absd_posix_mkdir(const char *, mode_t);
int absd_posix_rmdir(const char *);

static unsigned entropy_calls;
static int entropy_fails;
static int repeat_first;

int getentropy(void *buffer, size_t length) {
    assert(length == 6);
    ++entropy_calls;
    if (entropy_fails) {
        errno = EIO;
        return -1;
    }
    memset(buffer, entropy_calls == 1 || repeat_first ? 0 : 1, length);
    return 0;
}

int main(void) {
    char root[] = "/tmp/posix-mkdtemp.XXXXXX";
    assert(mkdtemp(root));
    mock_fs_root(root);
    mock_posix_root(root);
    mock_posix_reset();
    assert(absd_posix_mkdir("/build", 0700) == 0);
    assert(absd_posix_mkdir("/build/cache.AAAAAA", 0700) == 0);

    char path[] = "/build/cache.XXXXXX";
    assert(absd_posix_mkdtemp(path) == path);
    assert(strcmp(path, "/build/cache.BBBBBB") == 0 && entropy_calls == 2);
    assert(absd_posix_mkdir(path, 0700) < 0 && errno == EEXIST);

    char bad[] = "/build/cache.XXXXX";
    assert(absd_posix_mkdtemp(bad) == NULL && errno == EINVAL);
    assert(entropy_calls == 2 && strcmp(bad, "/build/cache.XXXXX") == 0);

    char missing[] = "/missing/cache.XXXXXX";
    assert(absd_posix_mkdtemp(missing) == NULL && errno == ENOENT);
    assert(entropy_calls == 3 && strcmp(missing, "/missing/cache.XXXXXX") == 0);

    entropy_fails = 1;
    strcpy(path, "/build/cache.XXXXXX");
    assert(absd_posix_mkdtemp(path) == NULL && errno == EIO);
    assert(entropy_calls == 4 && strcmp(path, "/build/cache.XXXXXX") == 0);

    entropy_fails = 0;
    repeat_first = 1;
    assert(absd_posix_mkdtemp(path) == NULL && errno == EEXIST);
    assert(entropy_calls == 132 && strcmp(path, "/build/cache.XXXXXX") == 0);
    assert(absd_posix_rmdir("/build/cache.BBBBBB") == 0);
    assert(absd_posix_rmdir("/build/cache.AAAAAA") == 0);
    assert(absd_posix_rmdir("/build") == 0);
    assert(rmdir(root) == 0);
    puts("test_mkdtemp OK");
    return 0;
}
