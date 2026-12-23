/* A renderer and input probe. C7 builds can also compile the raw surface alone. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <locale.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#ifdef ABSD
#include <absd/runtime.h>
#endif
#ifdef WITH_CURSES
#include <curses.h>
#endif

static void size_report(const char *phase) {
    struct winsize size = {0};
    errno = 0;
    int status = ioctl(STDIN_FILENO, TIOCGWINSZ, &size);
    int error = errno;
    uint32_t columns = 0, rows = 0;
    int known = 0;
#ifdef ABSD
    known = __absd_terminal_size(&columns, &rows);
#endif
    printf("SIZE %s ioctl=%d errno=%d ioctl_grid=%ux%u native=%d grid=%ux%u\n",
           phase, status, error, (unsigned)size.ws_col, (unsigned)size.ws_row,
           known, (unsigned)columns, (unsigned)rows);
    fflush(stdout);
}

static int surface(void) {
    char *term = getenv("TERM");
    errno = 0;
    int tty = isatty(STDIN_FILENO);
    int error = errno;
    printf("SURFACE TERM=%s isatty=%d errno=%d utf8_locale=%s\n",
           term ? term : "(unset)", tty, error,
           setlocale(LC_CTYPE, "C.UTF-8") ? "accepted" : "refused");
    size_report("before");
    fputs("KEY READY\n", stdout);
    fflush(stdout);

    /* Canonical line input preserves evidence even when real key delivery
       is missing. The driver must send an ordinary ASCII control and Enter. */
    unsigned char keys[32];
    ssize_t length = read(STDIN_FILENO, keys, sizeof keys);
    if (length <= 0) {
        fprintf(stderr, "PROBE INPUT ERROR length=%zd errno=%d\n", length, errno);
        return 1;
    }
    printf("KEY BYTES");
    for (ssize_t i = 0; i < length; ++i)
        printf(" %02x", (unsigned)keys[i]);
    putchar('\n');
    size_report("after");
    return 0;
}

#ifdef ABSD
static int modes(void) {
    struct termios saved;
    if (tcgetattr(STDOUT_FILENO, &saved) != 0)
        return 1;
    struct termios raw = saved;
    raw.c_lflag &= ~(ICANON | ECHO | ISIG);
    raw.c_iflag = 0;
    raw.c_oflag = 0;
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 1;
    if (tcsetattr(STDOUT_FILENO, TCSANOW, &raw) != 0)
        return 1;

    unsigned char key = 0;
    uint64_t start = __absd_std_ticks();
    int idle = read(STDIN_FILENO, &key, 1) == 0;
    uint64_t elapsed = __absd_std_ticks() - start;
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    int set = tcsetattr(STDIN_FILENO, TCSANOW, &raw);
    fputs("TERMINAL MODE READY\r\n", stdout);
    fflush(stdout);
    int literal = set == 0 && read(STDIN_FILENO, &key, 1) == 1 && key == 3;
    int restored = tcsetattr(STDIN_FILENO, TCSADRAIN, &saved) == 0;
    printf("TERMINAL MODES idle=%d ticks=%llu literal_vintr=%d restored=%d\n",
           idle, (unsigned long long)elapsed, literal, restored);
    return !(idle && elapsed >= 100 && literal && restored);
}

static int redirected(void) {
    struct winsize size = { .ws_row = 7, .ws_col = 11 };
    int tty = isatty(STDIN_FILENO);
    int rc = ioctl(STDIN_FILENO, TIOCGWINSZ, &size);
    int passed = !tty && rc == -1 && errno == ENOTTY && size.ws_row == 7 && size.ws_col == 11;
    puts(passed ? "TERMINAL REDIRECT ENOTTY" : "TERMINAL REDIRECT FAILED");
    return !passed;
}
#endif

static void renderer(void) {
    /* Draw independently of the advertised TERM to test the actual endpoint. */
    fputs("\033[2J\033[2;4H\033[31;44;1mRED\033[0m"
          "\033[4;9H\033[32;45;4mGREEN\033[0m"
          "\033[6;3H\033[7mREVERSE\033[0m\033[8;1H", stdout);
    fflush(stdout);
}

#ifdef WITH_CURSES
static int fill(int frame, int rows, int columns) {
    if (werase(stdscr) == ERR)
        return ERR;
    for (int row = 0; row < rows; ++row) {
        int width = columns - (row == rows - 1);
        for (int column = 0; column < width; ++column) {
            chtype glyph = (chtype)('A' + (row + column + frame) % 26);
            if (mvwaddch(stdscr, row, column, glyph) == ERR)
                return ERR;
        }
    }
    return wrefresh(stdscr);
}

static long long monotonic_ns(void) {
#ifdef ABSD
    /* C7 clock() scales boot ticks to CLOCKS_PER_SEC. */
    return (long long)clock() * (1000000000LL / CLOCKS_PER_SEC);
#else
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0)
        return -1;
    return (long long)value.tv_sec * 1000000000LL + value.tv_nsec;
#endif
}

static int curses_draw(int hold) {
    enum { FRAMES = 20 };
    SCREEN *screen = newterm(NULL, stdout, stdin);
    if (!screen) {
        fputs("CURSES INIT REFUSED\n", stderr);
        return 2;
    }
    int cb = cbreak();
    int echo_off = noecho();
    int keys = keypad(stdscr, TRUE);
    int cursor = curs_set(0);
    int rows, columns;
    getmaxyx(stdscr, rows, columns);
    long long begin = monotonic_ns();
    int drawn = 0;
    while (drawn < FRAMES && begin >= 0 && fill(drawn, rows, columns) == OK)
        ++drawn;
    long long end = monotonic_ns();
    int colors_ok = start_color() == OK &&
        init_pair(1, COLOR_RED, COLOR_BLUE) == OK &&
        init_pair(2, COLOR_GREEN, COLOR_MAGENTA) == OK;
    int drawn_grid = rows >= 8 && columns >= 16 && colors_ok &&
        werase(stdscr) == OK &&
        wattrset(stdscr, A_BOLD | COLOR_PAIR(1)) == OK &&
        mvwaddstr(stdscr, 1, 3, "RED") == OK &&
        wattrset(stdscr, A_UNDERLINE | COLOR_PAIR(2)) == OK &&
        mvwaddstr(stdscr, 3, 8, "GREEN") == OK &&
        wattrset(stdscr, A_REVERSE) == OK &&
        mvwaddstr(stdscr, 5, 2, "REVERSE") == OK &&
        wattrset(stdscr, A_NORMAL) == OK && wrefresh(stdscr) == OK;
    chtype red = drawn_grid ? mvwinch(stdscr, 1, 3) : 0;
    chtype green = drawn_grid ? mvwinch(stdscr, 3, 8) : 0;
    chtype reverse = drawn_grid ? mvwinch(stdscr, 5, 2) : 0;
    if (hold && drawn_grid) {
        wtimeout(stdscr, 15000);
        if (wgetch(stdscr) != 'q')
            drawn_grid = 0;
    }
    int restored = endwin();
    delscreen(screen);

    printf("CURSES grid=%dx%d cbreak=%d noecho=%d keypad=%d endwin=%d\n",
           columns, rows, cb, echo_off, keys, restored);
    long long elapsed = begin >= 0 && end >= begin ? end - begin : -1;
    printf("REDRAW frames=%d elapsed_ns=%lld\n", drawn, elapsed);
    printf("CURSES CELLS 1,3=%c,pair%d,bold%d 3,8=%c,pair%d,underline%d 5,2=%c,reverse%d\n",
           drawn_grid ? (int)(red & A_CHARTEXT) : '.', PAIR_NUMBER(red), !!(red & A_BOLD),
           drawn_grid ? (int)(green & A_CHARTEXT) : '.', PAIR_NUMBER(green), !!(green & A_UNDERLINE),
           drawn_grid ? (int)(reverse & A_CHARTEXT) : '.', !!(reverse & A_REVERSE));
    return !(drawn_grid && cb == OK && echo_off == OK && keys == OK && cursor != ERR &&
             restored == OK && elapsed >= 0 && drawn == FRAMES &&
             (red & A_CHARTEXT) == 'R' && PAIR_NUMBER(red) == 1 && (red & A_BOLD) &&
             (green & A_CHARTEXT) == 'G' && PAIR_NUMBER(green) == 2 && (green & A_UNDERLINE) &&
             (reverse & A_CHARTEXT) == 'R' && (reverse & A_REVERSE));
}

static int curses_keys(void) {
    SCREEN *screen = newterm(NULL, stdout, stdin);
    if (!screen) {
        fputs("CURSES INIT REFUSED\n", stderr);
        return 2;
    }
    int mode = cbreak();
    int echo_off = noecho();
    int keypad_on = keypad(stdscr, TRUE);
    wtimeout(stdscr, 3000);
    if (wrefresh(stdscr) != OK) {
        endwin();
        delscreen(screen);
        return 1;
    }
    fputs("CURSES KEY READY\n", stdout);
    fflush(stdout);
    const int expected[] = {
        KEY_UP, KEY_DOWN, KEY_LEFT, KEY_RIGHT, KEY_HOME, KEY_END,
        KEY_PPAGE, KEY_NPAGE, KEY_F(1), KEY_F(2), KEY_F(3), KEY_F(4),
        KEY_F(5), KEY_F(6), KEY_F(7), KEY_F(8), KEY_F(9), KEY_F(10),
        KEY_F(11), KEY_F(12)
    };
    unsigned matched = 0;
    int resized = 0;
    int command = ERR;
    for (unsigned event = 0; event < sizeof expected / sizeof *expected + 3; ++event) {
        int ch = wgetch(stdscr);
        if (ch == KEY_RESIZE) {
            resized++;
            int new_rows, new_columns;
            getmaxyx(stdscr, new_rows, new_columns);
            printf("CURSES RESIZE EVENT %dx%d\r\n", new_columns, new_rows);
            fflush(stdout);
        } else if (matched < sizeof expected / sizeof *expected && ch == expected[matched]) {
            matched++;
        } else {
            command = ch;
            break;
        }
    }
    int rows, columns;
    getmaxyx(stdscr, rows, columns);
    int restored = endwin();
    delscreen(screen);
    printf("CURSES KEYS cbreak=%d noecho=%d keypad=%d endwin=%d matched=%u resize=%d grid=%dx%d command=%d\n",
           mode, echo_off, keypad_on, restored, matched, resized, columns, rows, command);
    return !(mode == OK && echo_off == OK && keypad_on == OK && restored == OK &&
             matched == sizeof expected / sizeof *expected && command == 'q');
}
#endif

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "surface") == 0)
        return surface();
#ifdef ABSD
    if (argc == 2 && strcmp(argv[1], "modes") == 0)
        return modes();
    if (argc == 2 && strcmp(argv[1], "redirect") == 0)
        return redirected();
#endif
    if (argc == 2 && strcmp(argv[1], "render") == 0) {
        renderer();
        return 0;
    }
#ifdef WITH_CURSES
    if (argc == 2 && strcmp(argv[1], "draw") == 0)
        return curses_draw(0);
    if (argc == 2 && strcmp(argv[1], "hold") == 0)
        return curses_draw(1);
    if (argc == 2 && strcmp(argv[1], "keys") == 0)
        return curses_keys();
#endif
    fputs("usage: terminal-probe surface|render"
#ifdef ABSD
          "|modes|redirect"
#endif
#ifdef WITH_CURSES
          "|draw|hold|keys"
#endif
          "\n", stderr);
    return 2;
}
