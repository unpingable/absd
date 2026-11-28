/* The host REFERENCE variant (ABSD_SPAWN_HOST_REFERENCE) keeps the ABSD
   body's request rules and stop rule with real children: argv[0] must be the
   path, and the environment within the runtime's bounds; refusals before a
   spawn do not poison; a failed spawn is RUNTIME_ERROR and every later call
   EBUSY; exited and signalled children are EXITED and KILLED. The runner
   passes the path of a regular file that is not executable as argv[2]. One
   scenario per process. */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include "../absd_spawn.h"

extern char **environ;

static struct absd_spawn_result run(const char *path, const char *const *argv, size_t argc,
                                    int capture, enum absd_spawn_crash crash)
{
    struct absd_spawn_request q = {
        .path = path, .argv = argv, .argc = argc, .capture_stdout = capture, .crash_record = crash
    };
    return absd_spawn_run(&q);
}

static const char *const sh_exit3[] = {"/bin/sh", "-c", "exit 3"};

static void then_runs(void)
{
    struct absd_spawn_result r = run("/bin/sh", sh_exit3, 3, 0, ABSD_SPAWN_CRASH_OFF);
    assert(r.state == ABSD_SPAWN_EXITED && r.detail == 3 && !r.error_number && !r.cleanup_pending);
}

static void refused(struct absd_spawn_result r, int error)
{
    assert(r.state == ABSD_SPAWN_NOT_STARTED && r.error_number == error && !r.cleanup_pending);
    then_runs();
}

static void poisons(struct absd_spawn_result r, int error)
{
    assert(r.state == ABSD_SPAWN_RUNTIME_ERROR && r.error_number == error);
    r = run("/bin/sh", sh_exit3, 3, 0, ABSD_SPAWN_CRASH_OFF);
    assert(r.state == ABSD_SPAWN_NOT_STARTED && r.error_number == EBUSY && r.cleanup_pending == 1);
}

int main(int argc, char **argv)
{
    assert(argc == 3);
    const char *s = argv[1], *plain = argv[2];
    static const char *const bare[] = {"sh"};
    static const char *const holed[] = {"/bin/sh", NULL};
    static const char *const kill9[] = {"/bin/sh", "-c", "kill -9 $$"};
    static const char *const renamed[] = {"sh", "-c", "exit 3"};
    static const char *const missing[] = {"./no-such-tool"};
    const char *const not_image[] = {plain};
    /* argv[1..] reach the child verbatim: $0 and $1 are what the caller
       gave after the command. */
    static const char *const named[] = {"/bin/sh", "-c", "test \"$0\" = shown && test \"$1\" = 'a b'", "shown",
                                        "a b"};
    if (!strcmp(s, "exited")) {
        then_runs();
        then_runs();
    } else if (!strcmp(s, "argv-verbatim")) {
        struct absd_spawn_result r = run("/bin/sh", named, 5, 0, ABSD_SPAWN_CRASH_OFF);
        assert(r.state == ABSD_SPAWN_EXITED && r.detail == 0);
    } else if (!strcmp(s, "killed")) {
        struct absd_spawn_result r = run("/bin/sh", kill9, 3, 0, ABSD_SPAWN_CRASH_OFF);
        assert(r.state == ABSD_SPAWN_KILLED && r.detail == SIGKILL && !r.error_number);
        then_runs();
    } else if (!strcmp(s, "argv0-differs")) {
        refused(run("/bin/sh", renamed, 3, 0, ABSD_SPAWN_CRASH_OFF), EINVAL);
    } else if (!strcmp(s, "env-bounds")) {
        static char entries[33][16];
        static char *many[34];
        char **saved = environ;
        for (int i = 0; i < 33; ++i) {
            snprintf(entries[i], sizeof(entries[i]), "V%02d=%d", i, i);
            many[i] = entries[i];
        }
        environ = many;
        struct absd_spawn_result r = run("/bin/sh", sh_exit3, 3, 0, ABSD_SPAWN_CRASH_OFF);
        environ = saved;
        refused(r, E2BIG);
    } else if (!strcmp(s, "bare-name")) {
        refused(run("sh", bare, 1, 0, ABSD_SPAWN_CRASH_OFF), EINVAL);
    } else if (!strcmp(s, "argv-hole")) {
        refused(run("/bin/sh", holed, 2, 0, ABSD_SPAWN_CRASH_OFF), EINVAL);
    } else if (!strcmp(s, "crash-on")) {
        refused(run("/bin/sh", sh_exit3, 3, 0, ABSD_SPAWN_CRASH_ON), ENOTSUP);
    } else if (!strcmp(s, "crash-inherit")) {
        /* No crash records on Linux: refused as on a kernel without INHERIT,
           and the host's follow request is OFF. */
        assert(absd_spawn_crash_follow == ABSD_SPAWN_CRASH_OFF);
        struct absd_spawn_result r = run("/bin/sh", sh_exit3, 3, 0, ABSD_SPAWN_CRASH_INHERIT);
        assert(r.crash_unsupported);
        refused(r, ENOTSUP);
    } else if (!strcmp(s, "capture")) {
        refused(run("/bin/sh", sh_exit3, 3, 1, ABSD_SPAWN_CRASH_OFF), ENOTSUP);
    } else if (!strcmp(s, "missing")) {
        poisons(run("./no-such-tool", missing, 1, 0, ABSD_SPAWN_CRASH_OFF), ENOENT);
    } else if (!strcmp(s, "not-executable")) {
        poisons(run(plain, not_image, 1, 0, ABSD_SPAWN_CRASH_OFF), EACCES);
    } else {
        fprintf(stderr, "unknown scenario %s\n", s);
        return 2;
    }
    printf("%s PASS\n", s);
    return 0;
}
