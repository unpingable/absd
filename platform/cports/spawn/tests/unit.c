/* The shared spawn unit's own contract, against mocked runtime hooks
   (SPAWN-UNIT-DESIGN §1, §2, §7; absd_spawn.h): argv[0] must be the path and
   only argv[1..] reach spawn_image, verbatim; a bare name, an invalid argv or
   crash_record value, an argv[0] other than the path, crash record ON and a
   request past the runtime's bounds are refused before any runtime call,
   without poisoning; INHERIT is armed inside the construction scope,
   immediately before spawn_image and only for it, a kernel without it is
   ENOTSUP with nothing spawned and no poison, and a hook answer outside 1 or
   0 is a translated runtime error; an unaccounted kernel is ENOTSUP and
   flagged; a refusal after construction begins poisons even when no child
   remains; every hook error is reported as its translation, with the raw
   code beside it. The mocks return the runtime's own numbers literally,
   never a host errno macro. One scenario per process, because custody is
   process-global. */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "absd/runtime.h"
#include "../absd_spawn.h"

extern char **environ;
static const uint64_t token = (1ull << 63) | 9;
static const char *scenario;
static unsigned calls, spawns, begins;
static const char *want_path;
static const char *const *want_argv;
static size_t want_argc;
static int64_t refuse_spawn, refuse_begin, account = 1;
/* INHERIT: the hook's answer, and whether a request is armed for the next
   spawn_image (the runtime's one-shot, which that call spends). */
static int64_t inherit_answer = 1;
static int inherit_armed, inherit_calls, in_scope;
static enum absd_spawn_crash want_crash;

int64_t __absd_std_process_account_mode(void)
{
    ++calls;
    return account;
}

int64_t __absd_std_process_construction_begin(void)
{
    ++calls;
    ++begins;
    if (refuse_begin)
        return refuse_begin;
    in_scope = 1;
    return 0;
}

int64_t __absd_std_process_construction_finish(void)
{
    ++calls;
    in_scope = 0;
    return 0;
}

int64_t __absd_std_process_crash_record_inherit_next_child(void)
{
    ++calls;
    ++inherit_calls;
    /* Only inside the scope, so a refused begin leaves nothing armed. */
    assert(in_scope && !inherit_armed);
    inherit_armed = inherit_answer == 1;
    return inherit_answer;
}

int64_t __absd_std_process_failed_start(uint64_t (*out)[2])
{
    ++calls;
    /* No child exists: the refusal leaves nothing in custody. */
    (*out)[0] = 0;
    (*out)[1] = 0;
    return 0;
}

int64_t __absd_std_process_failed_start_end(uint64_t t)
{
    (void)t;
    abort();
}

int64_t __absd_std_process_failed_start_reap(uint64_t t, uint64_t (*out)[4])
{
    (void)t;
    (void)out;
    abort();
}

int64_t __absd_std_process_spawn_image(const struct absd_raw_spawn *r, uint64_t (*out)[5])
{
    ++calls;
    ++spawns;
    /* INHERIT reaches this spawn exactly when asked for and the kernel took
       it; the one-shot is spent here whatever the outcome. */
    assert(in_scope);
    assert(inherit_armed == (want_crash == ABSD_SPAWN_CRASH_INHERIT && inherit_answer == 1));
    assert(inherit_calls == (want_crash == ABSD_SPAWN_CRASH_INHERIT));
    inherit_armed = 0;
    inherit_calls = 0;
    assert(r->path_length == strlen(want_path) && !memcmp(r->path, want_path, r->path_length));
    /* argv[0] travels as the program name (the path), never as an argument. */
    assert(want_argc >= 1 && !strcmp(want_argv[0], want_path));
    assert(r->argc == want_argc - 1);
    for (size_t i = 0; i < r->argc; ++i) {
        assert(r->args[i][1] == strlen(want_argv[i + 1]));
        assert(!memcmp((const void *)r->args[i][0], want_argv[i + 1], r->args[i][1]));
    }
    size_t n = 0;
    while (environ[n])
        ++n;
    assert(r->envc == n && r->cwd_length == 0);
    assert(r->stdio[0] == ABSD_STDIO_INHERIT && r->stdio[1] == ABSD_STDIO_INHERIT &&
           r->stdio[2] == ABSD_STDIO_INHERIT);
    if (refuse_spawn)
        return refuse_spawn;
    memset(*out, 0, sizeof(*out));
    (*out)[0] = token;
    return 0;
}

int64_t __absd_std_process_wait_outcome(uint64_t t, uint64_t nonblocking, int64_t *value,
                                       uint64_t (*out)[4])
{
    ++calls;
    assert(t == token && nonblocking == 1);
    memset(*out, 0, sizeof(*out));
    (*out)[0] = 1;
    (*out)[1] = 3;
    *value = 0;
    return 1;
}

int64_t __absd_std_process_end_intent(uint64_t t)
{
    (void)t;
    abort();
}

ptrdiff_t __absd_std_handle_read(uint64_t h, unsigned char *b, size_t n, uint64_t timeout)
{
    (void)h, (void)b, (void)n, (void)timeout;
    abort();
}

int64_t __absd_std_handle_close(uint64_t h)
{
    (void)h;
    abort();
}

uint64_t __absd_std_ticks(void)
{
    static uint64_t ticks;
    return ++ticks;
}

static int is(const char *s)
{
    return !strcmp(scenario, s);
}

static struct absd_spawn_result run(const char *path, const char *const *argv, size_t argc,
                                    enum absd_spawn_crash crash)
{
    want_path = path;
    want_argv = argv;
    want_argc = argc;
    want_crash = crash;
    struct absd_spawn_request q = {
        .path = path, .argv = argv, .argc = argc, .capture_stdout = 0, .crash_record = crash
    };
    return absd_spawn_run(&q);
}

static char *small_env[] = {"PATH=/bin", NULL};

/* A refusal before any runtime call, then an ordinary spawn: the refusal did
   not poison. */
static void refused_then_runs(struct absd_spawn_result r, int error)
{
    assert(r.state == ABSD_SPAWN_NOT_STARTED && r.error_number == error);
    assert(!r.cleanup_pending && !r.child && !r.native_error && !r.unaccounted && calls == 0);
    environ = small_env;
    static const char *const argv[] = {"/bin/tool", "x"};
    r = run("/bin/tool", argv, 2, ABSD_SPAWN_CRASH_OFF);
    assert(r.state == ABSD_SPAWN_EXITED && r.detail == 3 && !r.error_number && spawns == 1);
}

/* A spawn refused after construction began, with no child: translated,
   poisoned, and nothing held. */
static void refused_after_begin(int64_t native, int error)
{
    static const char *const tool[] = {"/bin/tool", "--flag"};
    refuse_spawn = native;
    struct absd_spawn_result r = run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_OFF);
    assert(r.state == ABSD_SPAWN_RUNTIME_ERROR && r.error_number == error && r.native_error == native);
    assert(!r.cleanup_pending && !r.child && !r.cleanup_error);
    refuse_spawn = 0;
    unsigned before = calls;
    r = run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_OFF);
    assert(r.state == ABSD_SPAWN_NOT_STARTED && r.error_number == EBUSY);
    assert(r.cleanup_pending == 1 && r.child == 0 && calls == before);
}

static char entries[ABSD_SPAWN_MAX_ENVC + 1][16];
static char *many_env[ABSD_SPAWN_MAX_ENVC + 2];

int main(int argc, char **argv)
{
    assert(argc == 2);
    scenario = argv[1];
    environ = small_env;
    static const char *const rel[] = {"./tool", "a b", ""};
    static const char *const sub[] = {"sub/tool"};
    static const char *const up[] = {"../bin/tool", "-x"};
    static const char *const tool[] = {"/bin/tool", "--flag"};
    /* A name other than the path cannot reach the child: refused. */
    static const char *const renamed[] = {"shown-name", "--flag"};
    static const char *const holed[] = {"/bin/tool", NULL};
    static const char *const bare[] = {"tool"};
    if (is("relative-dot")) {
        struct absd_spawn_result r = run("./tool", rel, 3, ABSD_SPAWN_CRASH_OFF);
        assert(r.state == ABSD_SPAWN_EXITED && spawns == 1);
    } else if (is("relative-sub")) {
        struct absd_spawn_result r = run("sub/tool", sub, 1, ABSD_SPAWN_CRASH_OFF);
        assert(r.state == ABSD_SPAWN_EXITED && spawns == 1);
    } else if (is("relative-up")) {
        struct absd_spawn_result r = run("../bin/tool", up, 2, ABSD_SPAWN_CRASH_OFF);
        assert(r.state == ABSD_SPAWN_EXITED && spawns == 1);
    } else if (is("argv0-is-path")) {
        struct absd_spawn_result r = run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_OFF);
        assert(r.state == ABSD_SPAWN_EXITED && spawns == 1);
    } else if (is("argv0-differs")) {
        refused_then_runs(run("/bin/tool", renamed, 2, ABSD_SPAWN_CRASH_OFF), EINVAL);
    } else if (is("bare-name")) {
        refused_then_runs(run("tool", bare, 1, ABSD_SPAWN_CRASH_OFF), EINVAL);
    } else if (is("empty-path")) {
        refused_then_runs(run("", bare, 1, ABSD_SPAWN_CRASH_OFF), EINVAL);
    } else if (is("argc-zero")) {
        refused_then_runs(run("/bin/tool", tool, 0, ABSD_SPAWN_CRASH_OFF), EINVAL);
    } else if (is("argv-null")) {
        refused_then_runs(run("/bin/tool", NULL, 1, ABSD_SPAWN_CRASH_OFF), EINVAL);
    } else if (is("argv-hole")) {
        refused_then_runs(run("/bin/tool", holed, 2, ABSD_SPAWN_CRASH_OFF), EINVAL);
    } else if (is("crash-invalid")) {
        refused_then_runs(run("/bin/tool", tool, 2, (enum absd_spawn_crash)7), EINVAL);
    } else if (is("crash-on-unsupported")) {
        refused_then_runs(run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_ON), ENOTSUP);
    } else if (is("crash-inherit-requested")) {
        /* Armed after begin, spent by this spawn. */
        assert(absd_spawn_crash_follow == ABSD_SPAWN_CRASH_INHERIT);
        struct absd_spawn_result r = run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_INHERIT);
        assert(r.state == ABSD_SPAWN_EXITED && !r.crash_unsupported && spawns == 1);
        r = run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_OFF);
        assert(r.state == ABSD_SPAWN_EXITED && spawns == 2);
    } else if (is("crash-inherit-unsupported")) {
        /* A kernel without INHERIT: refused, never ignored (#231 B6). Nothing
           spawned, the scope closed, not poisoned. */
        inherit_answer = 0;
        struct absd_spawn_result r = run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_INHERIT);
        assert(r.state == ABSD_SPAWN_NOT_STARTED && r.error_number == ENOTSUP && r.crash_unsupported);
        assert(!r.native_error && !r.cleanup_pending && !r.unaccounted && !spawns && !in_scope);
        assert(!strcmp(absd_spawn_reason(&r), "crash-record inheritance not supported by this kernel"));
        inherit_calls = 0;
        r = run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_OFF);
        assert(r.state == ABSD_SPAWN_EXITED && spawns == 1);
    } else if (is("crash-inherit-hook-error") || is("crash-inherit-hook-positive")) {
        /* Outside the hook's 1-or-0 contract: a runtime error, translated,
           and the unit stops; still nothing spawned, the scope closed. */
        int negative = is("crash-inherit-hook-error");
        inherit_answer = negative ? -38 : 2;
        struct absd_spawn_result r = run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_INHERIT);
        assert(r.state == ABSD_SPAWN_RUNTIME_ERROR && r.error_number == (negative ? ENOSYS : EIO));
        assert(r.native_error == inherit_answer && !r.crash_unsupported && !spawns && !in_scope);
        unsigned before = calls;
        r = run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_OFF);
        assert(r.error_number == EBUSY && r.cleanup_pending && calls == before);
    } else if (is("crash-inherit-begin-refused")) {
        /* construction_begin refused (-11, another scope open): nothing was
           armed, so no later spawn inherits a stale request. */
        refuse_begin = -11;
        struct absd_spawn_result r = run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_INHERIT);
        assert(r.state == ABSD_SPAWN_NOT_STARTED && r.error_number == EAGAIN && r.native_error == -11);
        assert(!inherit_calls && !inherit_armed && !r.crash_unsupported && !spawns);
        refuse_begin = 0;
        r = run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_OFF);
        assert(r.state == ABSD_SPAWN_EXITED && spawns == 1);
    } else if (is("crash-inherit-refused-early")) {
        /* Refused before any runtime call: no INHERIT call either. */
        static char *keyless[] = {"PATH=/bin", "=value", NULL};
        environ = keyless;
        struct absd_spawn_result r = run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_INHERIT);
        assert(r.error_number == EINVAL && !inherit_calls && calls == 0);
    } else if (is("env-bounds")) {
        /* One entry past MAX_ENVC: the runtime would refuse -2003 after
           construction began, and poison. */
        for (int i = 0; i <= ABSD_SPAWN_MAX_ENVC; ++i) {
            snprintf(entries[i], sizeof(entries[i]), "V%02d=%d", i, i);
            many_env[i] = entries[i];
        }
        environ = many_env;
        refused_then_runs(run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_OFF), E2BIG);
    } else if (is("env-bad-key")) {
        static char *keyless[] = {"PATH=/bin", "=value", NULL};
        environ = keyless;
        refused_then_runs(run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_OFF), EINVAL);
    } else if (is("account-zero")) {
        /* Not accounted: no child can start here. Flagged, not poisoned. */
        account = 0;
        struct absd_spawn_result r = run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_OFF);
        assert(r.state == ABSD_SPAWN_NOT_STARTED && r.error_number == ENOTSUP && r.unaccounted);
        assert(r.native_error == 0 && !begins && !spawns && !r.cleanup_pending);
        assert(!strcmp(absd_spawn_reason(&r),
                       "process accounting is not enabled (accounted FSD profile required); "
                       "run the command directly from the session shell"));
        account = 1;
        r = run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_OFF);
        assert(r.state == ABSD_SPAWN_EXITED && spawns == 1);
    } else if (is("account-error")) {
        /* The runtime's stale-association refusal: translated, not flagged. */
        account = -116;
        struct absd_spawn_result r = run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_OFF);
        assert(r.state == ABSD_SPAWN_NOT_STARTED && r.error_number == ESTALE && r.native_error == -116);
        assert(!r.unaccounted && !begins);
    } else if (is("post-begin-no-child")) {
        /* A spawn refusal with no failed-start child: nothing is held, yet
           the unit is poisoned and later calls make no runtime call. */
        refused_after_begin(-8, ENOEXEC);
    } else if (is("post-begin-runtime-code")) {
        /* The runtime's own refusal: the POSIX errno, and its name. */
        refused_after_begin(ABSD_SPAWN_RT_NOT_A_FILE, EACCES);
    } else if (is("session-ceiling")) {
        /* A session ceiling the runtime named: EAGAIN, and the ceiling. */
        static const char *const tool[] = {"/bin/tool", "--flag"};
        refuse_spawn = ABSD_SPAWN_RT_SESSION_PROCESS_LIMIT;
        struct absd_spawn_result r = run("/bin/tool", tool, 2, ABSD_SPAWN_CRASH_OFF);
        assert(r.state == ABSD_SPAWN_RUNTIME_ERROR && r.error_number == EAGAIN);
        assert(!strcmp(absd_spawn_reason(&r),
                       "this session is at its limit of 8 processes, counting its shell (see process(7))"));
        refuse_spawn = 0;
    } else if (is("translate")) {
        static const struct {
            int64_t native;
            int error;
        } table[] = {
            {ABSD_SPAWN_RT_INVALID, EINVAL}, {ABSD_SPAWN_RT_TOO_LARGE, E2BIG},
            {ABSD_SPAWN_RT_NO_PATH_SEARCH, ENOENT}, {ABSD_SPAWN_RT_BAD_ENVIRONMENT, EINVAL},
            {ABSD_SPAWN_RT_NOT_A_FILE, EACCES}, {ABSD_SPAWN_RT_IMAGE_TOO_LARGE, ENOEXEC},
            {ABSD_SPAWN_RT_NOT_A_DIRECTORY, ENOTDIR}, {-2015, EPERM},
            {ABSD_SPAWN_RT_SESSION_PROCESS_LIMIT, EAGAIN}, {ABSD_SPAWN_RT_SESSION_LEASE_LIMIT, EAGAIN},
            {ABSD_SPAWN_RT_SESSION_PIPE_LIMIT, EAGAIN}, {ABSD_SPAWN_RT_SESSION_START_BUSY, EAGAIN},
            {-2, ENOENT}, {-8, ENOEXEC},
            {-110, ETIMEDOUT}, {-116, ESTALE}, {-38, ENOSYS}, {-108, EIO}, {-2000, EIO}, {-2105, EIO},
            {-9999, EIO}, {0, EIO}, {2, EIO},
        };
        for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); ++i)
            assert(absd_spawn_errno(table[i].native) == table[i].error);
    } else {
        fprintf(stderr, "unknown scenario %s\n", scenario);
        return 2;
    }
    printf("%s PASS\n", scenario);
    return 0;
}
