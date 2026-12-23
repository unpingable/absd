/* Included in the ncurses input translation unit by the ABSD port. */
#include <poll.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <absd/runtime.h>

enum absd_input_result { ABSD_INPUT_ERROR = -1, ABSD_INPUT_IDLE,
                        ABSD_INPUT_READY, ABSD_INPUT_RESIZE };

static enum absd_input_result
absd_wait_input(int fd, int delay, int *rows, int *cell_columns)
{
    struct pollfd input = { .fd = fd, .events = POLLIN };
    const uint64_t start = __absd_std_ticks();
    int remaining = delay;
    for (;;) {
        struct winsize size;
        if (ioctl(fd, TIOCGWINSZ, &size) == 0 && size.ws_row && size.ws_col &&
            (size.ws_row != *rows || size.ws_col != *cell_columns)) {
            *rows = size.ws_row;
            *cell_columns = size.ws_col;
            return ABSD_INPUT_RESIZE;
        }
        const int slice = remaining < 0 || remaining > 25 ? 25 : remaining;
        const int ready = poll(&input, 1, slice);
        if (ready < 0 || (input.revents & POLLNVAL))
            return ABSD_INPUT_ERROR;
        if (ready > 0)
            return ABSD_INPUT_READY;
        if (delay >= 0) {
            uint64_t elapsed = __absd_std_ticks() - start;
            if (elapsed >= (uint64_t)delay)
                return ABSD_INPUT_IDLE;
            remaining = delay - (int)elapsed;
        }
    }
}
