/* Linux PTY fixture for the editor adapter. Target builds never use it. */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#include "absd/runtime.h"

static struct termios saved;
static int key_fd = -1;

int64_t __absd_std_foreground_enter(void) {
    if (getenv("NEATVI_TEST_DENY")) return -16;
    const char *descriptor = getenv("NEATVI_TEST_KEY_FD");
    if (!descriptor) return -95;
    key_fd = atoi(descriptor);
    if (key_fd <= STDERR_FILENO || tcgetattr(key_fd, &saved) != 0) return -95;
    struct termios mode = saved;
    mode.c_lflag &= ~(ICANON | ECHO | ISIG);
    mode.c_iflag &= ~ICRNL;  /* Pass the CR the ABSD producer delivers. */
    return tcsetattr(key_fd, TCSAFLUSH, &mode) == 0 ? 0 : -5;
}

int64_t __absd_std_foreground_read(unsigned char *out, size_t length) {
    ssize_t n = read(key_fd, out, length);
    return n > 0 ? n : -32;
}

int64_t __absd_std_foreground_restore(void) {
    if (tcsetattr(key_fd, TCSANOW, &saved) != 0) return -5;
    return getenv("NEATVI_TEST_LOST_RESTORE") ? -110 : 0;
}

int __absd_terminal_size(uint32_t *cols, uint32_t *rows) {
    struct winsize size;
    if (ioctl(key_fd, TIOCGWINSZ, &size) || !size.ws_col || !size.ws_row) return 0;
    *cols = size.ws_col;
    *rows = size.ws_row;
    return 1;
}

ssize_t __real_read(int fd, void *out, size_t length);
ssize_t __wrap_read(int fd, void *out, size_t length) {
    if (fd == STDIN_FILENO) {
        fputs("neatvi fixture: unexpected read from stdin\n", stderr);
        _Exit(99);
    }
    return __real_read(fd, out, length);
}

int __real_fsync(int fd);
int __wrap_fsync(int fd) {
    if (getenv("NEATVI_TEST_SAVE_SYNC_FAIL")) {
        errno = EIO;
        return -1;
    }
    return __real_fsync(fd);
}

/* ABSD storage without a clock reports modification time zero for every
   file, including one the editor has just created. Linux cannot. */
static int unclocked(int result, struct stat *attr) {
    if (result == 0 && getenv("NEATVI_TEST_UNCLOCKED")) {
        attr->st_mtim.tv_sec = 0;
        attr->st_mtim.tv_nsec = 0;
    }
    return result;
}

int __real_stat(const char *path, struct stat *attr);
int __wrap_stat(const char *path, struct stat *attr) {
    return unclocked(__real_stat(path, attr), attr);
}

int __real_lstat(const char *path, struct stat *attr);
int __wrap_lstat(const char *path, struct stat *attr) {
    return unclocked(__real_lstat(path, attr), attr);
}

int __real_fstat(int fd, struct stat *attr);
int __wrap_fstat(int fd, struct stat *attr) {
    return unclocked(__real_fstat(fd, attr), attr);
}
