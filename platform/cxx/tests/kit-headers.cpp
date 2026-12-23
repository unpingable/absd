#include <absd/kit.h>
#include <absd/runtime.h>
#include <absd/syscall.h>
#include <poll.h>
#include <stdio-bufio.h>
#include <sys/_initfini.h>
#include <sys/iconvnls.h>
#include <unctrl.h>

// The pinned libc does not implement poll or iconv. Check the linkage of
// their declarations without requiring the corresponding definitions.
extern "C" decltype(poll) poll;
extern "C" decltype(_iconv_nls_open) _iconv_nls_open;

int main() {
    // Taking the addresses checks linkage without invoking internal stdio
    // or start-up routines on a live process.
    int (*volatile flush)(FILE *) = __bufio_flush;
    void (*volatile init)() = __libc_init_array;
    if (!flush || !init || !unctrl('\n') || !absd_fd_is_open(1) ||
        !__absd_std_getpid() || absd_sys3(ABSD_SYS_TIME, 0, 0, 0) < 0)
        return 1;
    return 0;
}
