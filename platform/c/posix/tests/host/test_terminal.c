#include <assert.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>
#include "mock_runtime.h"
#include "posix_names.h"

int absd_isatty(int);
ssize_t absd_read(int, void *, size_t);
ssize_t absd_write(int, const void *, size_t);
int POSIX_FN(ioctl)(int, unsigned long, void *);
int POSIX_FN(tcgetattr)(int, struct termios *);
int POSIX_FN(tcsetattr)(int, int, const struct termios *);
speed_t POSIX_FN(cfgetospeed)(const struct termios *);
speed_t POSIX_FN(cfgetispeed)(const struct termios *);
int POSIX_FN(cfsetospeed)(struct termios *, speed_t);
int POSIX_FN(cfsetispeed)(struct termios *, speed_t);
int POSIX_FN(poll)(struct pollfd *, nfds_t, int);
extern uint32_t mock_terminal_roles, mock_terminal_columns, mock_terminal_rows;
extern int mock_terminal_flags;
extern int64_t mock_terminal_refusal;
extern uint64_t mock_terminal_wait;
void mock_terminal_input(const unsigned char *, size_t, int);

#define poll absd_posix_poll
#define ioctl absd_posix_ioctl
#include "../../../../cports/ncurses/absd-input.h"
#undef ioctl
#undef poll

uint64_t __absd_std_ticks(void) { return 0; }

int main(void) {
    struct termios mode, cooked;
    struct winsize window = { .ws_col = 7, .ws_row = 2 };
    mock_terminal_columns = 128;
    mock_terminal_rows = 59;
    mock_terminal_roles = 3;
    assert(absd_isatty(1));
    assert(!absd_isatty(2) && errno == ENOTTY);
    assert(POSIX_FN(ioctl)(2, TIOCGWINSZ, &window) == -1 && errno == ENOTTY);
    assert(window.ws_col == 7 && window.ws_row == 2);
    assert(POSIX_FN(ioctl)(1, TIOCGWINSZ, &window) == 0);
    assert(window.ws_col == 128 && window.ws_row == 59);
    mock_terminal_columns = 92;
    mock_terminal_rows = 29;
    assert(POSIX_FN(ioctl)(0, TIOCGWINSZ, &window) == 0);
    assert(window.ws_col == 92 && window.ws_row == 29);
    assert(POSIX_FN(tcgetattr)(1, &cooked) == 0);
    mode = cooked;
    assert(POSIX_FN(cfgetospeed)(&mode) == B38400);
    assert(POSIX_FN(cfsetospeed)(&mode, B9600) == 0);
    assert(POSIX_FN(cfsetispeed)(&mode, 0) == 0);
    assert(POSIX_FN(cfgetispeed)(&mode) == B9600);
    mode.c_lflag &= ~(ICANON | ECHO);
    mode.c_cc[VTIME] = 2;
    mode.c_cc[VMIN] = 0;
    mode.c_iflag = IXON;
    mode.c_oflag = 0;
    assert(POSIX_FN(tcsetattr)(1, TCSANOW, &mode) == -1 && errno == EINVAL);
    mode.c_iflag = 0;
    mock_terminal_refusal = -16;
    assert(POSIX_FN(tcsetattr)(1, TCSANOW, &mode) == -1 && errno == EBUSY);
    struct termios observed;
    assert(POSIX_FN(tcgetattr)(1, &observed) == 0 && (observed.c_lflag & ICANON));
    mock_terminal_refusal = 0;
    assert(POSIX_FN(tcsetattr)(1, TCSANOW, &mode) == 0 && mock_terminal_flags == 2);
    struct pollfd input = { .fd = 0, .events = POLLIN };
    assert(POSIX_FN(poll)(&input, 1, 37) == 0 && mock_terminal_wait == 37);
    unsigned char bytes[8];
    assert(absd_read(0, bytes, 1) == 0 && mock_terminal_wait == 200);
    mock_terminal_input((const unsigned char *)"\033[A", 3, 0);
    assert(POSIX_FN(poll)(&input, 1, 0) == 1 && input.revents == POLLIN);
    int rows = 59, columns = 128;
    assert(absd_wait_input(0, 0, &rows, &columns) == ABSD_INPUT_RESIZE);
    assert(rows == 29 && columns == 92);
    assert(absd_wait_input(0, 0, &rows, &columns) == ABSD_INPUT_READY);
    assert(absd_read(0, bytes, 1) == 1 && bytes[0] == '\033');
    assert(absd_read(0, bytes, sizeof bytes) == 2 && memcmp(bytes, "[A", 2) == 0);
    mock_terminal_input(NULL, 0, 1);
    assert(POSIX_FN(poll)(&input, 1, 0) == 1 && input.revents == (POLLIN | POLLHUP));
    assert(POSIX_FN(tcsetattr)(0, TCSADRAIN, &cooked) == 0 && mock_terminal_flags == -1);
    puts("test_terminal OK");
}
