#include <absd/runtime.h>

#include <cstdio>
#include <cstdlib>
#include <time.h>

extern "C" ptrdiff_t __absd_std_read(unsigned char *bytes, size_t length) {
    size_t result = std::fread(bytes, 1, length, stdin);
    if (result == 0 && std::ferror(stdin)) return -1;
    return static_cast<ptrdiff_t>(result);
}

extern "C" ptrdiff_t __absd_std_write(const unsigned char *bytes, size_t length) {
    size_t result = std::fwrite(bytes, 1, length, stdout);
    if (std::fflush(stdout) != 0) return -1;
    return static_cast<ptrdiff_t>(result);
}

extern "C" ptrdiff_t __absd_std_stderr_write(const unsigned char *bytes, size_t length) {
    size_t result = std::fwrite(bytes, 1, length, stderr);
    if (std::fflush(stderr) != 0) return -1;
    return static_cast<ptrdiff_t>(result);
}

extern "C" [[noreturn]] void __absd_std_exit(int32_t status) { std::_Exit(status); }

extern "C" uint64_t __absd_std_ticks(void) {
    struct timespec now {};
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) std::abort();
    return static_cast<uint64_t>(now.tv_sec) * 1000 + static_cast<uint64_t>(now.tv_nsec) / 1000000;
}
