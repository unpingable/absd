/* POSIX terminal operations over the ABSD foreground lease and size cell. */
#include <limits.h>
#include <poll.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>
#include "posix_names.h"

#define ABSD_WAIT_POLL UINT64_MAX

static const struct termios cooked = {
    .c_iflag = ICRNL,
    .c_oflag = OPOST | ONLCR,
    .c_cflag = CS8 | CREAD,
    .c_lflag = ICANON | ECHO | ISIG,
    .c_cc = { [VINTR] = 3, [VEOF] = 4, [VERASE] = 127, [VKILL] = 21, [VMIN] = 1 },
    .c_ispeed = B38400, .c_ospeed = B38400,
};
static struct termios attributes;
static int configured;

static const struct termios *current(void) { return configured ? &attributes : &cooked; }

static int terminal(int fd) {
    return fd >= 0 && fd <= 2 && absd_fd_is_open(fd) &&
           (__absd_c_terminal_roles() & (1u << fd));
}

speed_t POSIX_FN(cfgetispeed)(const struct termios *t) { return t->c_ispeed; }
speed_t POSIX_FN(cfgetospeed)(const struct termios *t) { return t->c_ospeed; }

static int valid_speed(speed_t speed) {
    /* Picolibc stores the bit rate itself. The host uses encoded B constants. */
#ifdef ABSD_HOST_TEST
    return speed <= B38400;
#else
    switch (speed) {
        case B0: case B50: case B75: case B110: case B134: case B150:
        case B200: case B300: case B600: case B1200: case B1800: case B2400:
        case B4800: case B9600: case B19200: case B38400: case B57600:
        case B115200: case B230400: return 1;
        default: return 0;
    }
#endif
}

int POSIX_FN(cfsetispeed)(struct termios *t, speed_t speed) {
    if (!valid_speed(speed)) return absd_posix_fail(-22);
    t->c_ispeed = speed ? speed : t->c_ospeed;
    return 0;
}

int POSIX_FN(cfsetospeed)(struct termios *t, speed_t speed) {
    if (!valid_speed(speed)) return absd_posix_fail(-22);
    t->c_ospeed = speed;
    return 0;
}

int POSIX_FN(tcgetattr)(int fd, struct termios *t) {
    if (!terminal(fd)) return absd_posix_fail(-25);
    if (!t) return absd_posix_fail(-14);
    *t = *current();
    return 0;
}

int POSIX_FN(tcsetattr)(int fd, int action, const struct termios *t) {
    if (!terminal(fd) || !terminal(0)) return absd_posix_fail(-25);
    if (!t) return absd_posix_fail(-14);
    if (action != TCSANOW && action != TCSADRAIN) return absd_posix_fail(-22);
    if ((t->c_iflag & ~ICRNL) || (t->c_oflag & ~(OPOST | ONLCR)) ||
        (t->c_lflag & ~(ICANON | ECHO | ISIG)) || t->c_cflag != cooked.c_cflag ||
        !valid_speed(t->c_ispeed) || !valid_speed(t->c_ospeed))
        return absd_posix_fail(-22);
    for (size_t i = 0; i < NCCS; i++)
        if (i != VMIN && i != VTIME && t->c_cc[i] != cooked.c_cc[i])
            return absd_posix_fail(-22);
    int flags = -1;
    if (t->c_lflag & ICANON) {
        if ((t->c_lflag & (ECHO | ISIG)) != (ECHO | ISIG) || !(t->c_iflag & ICRNL) ||
            t->c_oflag != cooked.c_oflag)
            return absd_posix_fail(-22);
    } else {
        flags = ((t->c_lflag & ECHO) ? 1 : 0) | ((t->c_lflag & ISIG) ? 2 : 0) |
                ((t->c_iflag & ICRNL) ? 4 : 0) |
                ((t->c_oflag & (OPOST | ONLCR)) == (OPOST | ONLCR) ? 8 : 0);
    }
    int64_t result = __absd_c_terminal_mode(flags);
    if (result < 0) return absd_posix_fail(result);
    attributes = *t;
    configured = 1;
    return 0;
}

int POSIX_FN(ioctl)(int fd, unsigned long op, void *param) {
    if (op != TIOCGWINSZ || !terminal(fd)) return absd_posix_fail(-25);
    if (!param) return absd_posix_fail(-14);
    uint32_t cols, rows;
    if (!__absd_terminal_size(&cols, &rows)) return absd_posix_fail(-25);
    if (!cols || !rows || cols > USHRT_MAX || rows > USHRT_MAX)
        return absd_posix_fail(-75);
    *(struct winsize *)param = (struct winsize){ .ws_row = rows, .ws_col = cols };
    return 0;
}

/* Hooks called by libabs when this archive's terminal adapter is linked. */
int absd_posix_terminal_read_mode(void) { return configured && !(attributes.c_lflag & ICANON); }

ssize_t absd_posix_terminal_read(unsigned char *bytes, size_t length) {
    const size_t minimum = attributes.c_cc[VMIN] < length ? attributes.c_cc[VMIN] : length;
    const uint64_t period = (uint64_t)attributes.c_cc[VTIME] * 100;
    uint64_t wait = minimum ? 0 : period ? period : ABSD_WAIT_POLL;
    size_t received = 0;
    for (;;) {
        int64_t ready = __absd_c_wait_input(wait);
        if (ready < 0) return received ? (ssize_t)received : absd_posix_fail(ready);
        if (ready != 1) break;
        received += __absd_c_take_terminal(bytes + received, length - received);
        if (received == length) break;
        wait = received >= minimum ? ABSD_WAIT_POLL : period;
    }
    return (ssize_t)received;
}

int POSIX_FN(poll)(struct pollfd *fds, nfds_t count, int timeout) {
    if ((count && !fds) || timeout < -1) return absd_posix_fail(-22);
    int ready = 0;
    struct pollfd *input = NULL;
    for (nfds_t i = 0; i < count; i++) {
        struct pollfd *p = &fds[i];
        p->revents = 0;
        if (p->fd < 0) continue;
        if (!absd_fd_is_open(p->fd)) p->revents = POLLNVAL;
        else if (p->events & ~POLLIN) return absd_posix_fail(-22);
        else if (p->events & POLLIN) {
            if (p->fd == 0) {
                if (input) return absd_posix_fail(-22);
                input = p;
            } else if (p->fd >= 3) p->revents = POLLIN;
            else return absd_posix_fail(-22);
        }
        if (p->revents) ready++;
    }
    if (input) {
        uint64_t wait = ready || timeout == 0 ? ABSD_WAIT_POLL : timeout < 0 ? 0 : (uint64_t)timeout;
        int64_t result = __absd_c_wait_input(wait);
        if (result < 0) return absd_posix_fail(result);
        if (result != 0) {
            input->revents = result == 2 ? POLLIN | POLLHUP : POLLIN;
            ready++;
        }
    } else if (!ready && timeout != 0) {
        return absd_posix_fail(-22);
    }
    return ready;
}
