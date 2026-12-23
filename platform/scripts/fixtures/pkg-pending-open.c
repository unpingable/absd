#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* Stop the test process before Rust gets back its new file descriptor. */
int open64(const char *path, int flags, ...) {
    int (*next_open)(const char *, int, ...) = dlsym(RTLD_NEXT, "open64");
    mode_t mode = 0;
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        mode = va_arg(args, mode_t);
        va_end(args);
    }
    int fd = next_open(path, flags, mode);
    const char *prefix = getenv("ABSD_PKG_TEST_STOP_CREATE");
    if (fd >= 0 && (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)
        && prefix && strncmp(path, prefix, strlen(prefix)) == 0) {
        static unsigned creates;
        if (!getenv("ABSD_PKG_TEST_FAIL_REGISTER")) {
            raise(SIGSTOP);
        } else if (++creates == 2) {
            raise(SIGSTOP);
            close(fd);
            errno = EIO;
            return -1;
        }
    }
    return fd;
}
